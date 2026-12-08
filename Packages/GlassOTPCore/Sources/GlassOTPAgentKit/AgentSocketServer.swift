import Darwin
import Foundation

/// Local-only request listener: a Unix domain socket in a 0700 directory,
/// itself 0600, accepting only peers whose effective uid matches
/// `allowedUID`. There is no TCP, UDP or Bonjour listener anywhere.
public final class AgentSocketServer: @unchecked Sendable {
    public typealias Handler = @Sendable (AgentRequest, AgentPeerInfo) async -> AgentResponse
    /// Called for connections refused before a request is handled.
    public typealias RefusalHandler = @Sendable (AgentPeerInfo?, String) -> Void

    public let socketPath: String
    public let allowedUID: uid_t

    private let handler: Handler
    private let onRefusal: RefusalHandler?
    private let maxConcurrentConnections: Int
    private let requestReadTimeout: TimeInterval
    private let lock = NSLock()
    private let acceptQueue = DispatchQueue(label: "com.robinvivant.glassotp.agent.accept")
    private var listenFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var activeConnections = 0
    private var inflight: [UUID: Task<Void, Never>] = [:]
    private var boundInode: ino_t = 0

    public init(
        socketPath: String,
        allowedUID: uid_t = geteuid(),
        maxConcurrentConnections: Int = 8,
        requestReadTimeout: TimeInterval = 5,
        onRefusal: RefusalHandler? = nil,
        handler: @escaping Handler
    ) {
        self.socketPath = socketPath
        self.allowedUID = allowedUID
        self.maxConcurrentConnections = maxConcurrentConnections
        self.requestReadTimeout = requestReadTimeout
        self.onRefusal = onRefusal
        self.handler = handler
    }

    deinit {
        stop()
    }

    public var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return listenFD >= 0
    }

    /// The listening descriptor (tests inspect its address family).
    var listeningDescriptor: Int32 {
        lock.lock()
        defer { lock.unlock() }
        return listenFD
    }

    public func start() throws {
        lock.lock()
        defer { lock.unlock() }
        guard listenFD < 0 else { return }

        let directory = (socketPath as NSString).deletingLastPathComponent
        try AgentPaths.ensurePrivateDirectory(directory)
        try removeStaleSocketIfOwned()

        var address = try AgentSocketIO.makeAddress(path: socketPath)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentPathError.posix("socket", errno) }
        AgentSocketIO.setCloseOnExec(fd)

        let previousMask = umask(0o177)
        let bindResult = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        let bindErrno = errno
        umask(previousMask)
        guard bindResult == 0 else {
            close(fd)
            throw AgentPathError.posix("bind \(socketPath)", bindErrno)
        }
        guard chmod(socketPath, 0o600) == 0 else {
            let code = errno
            close(fd)
            unlink(socketPath)
            throw AgentPathError.posix("chmod \(socketPath)", code)
        }
        var info = stat()
        if lstat(socketPath, &info) == 0 {
            boundInode = info.st_ino
        }
        guard listen(fd, 16) == 0 else {
            let code = errno
            close(fd)
            unlink(socketPath)
            throw AgentPathError.posix("listen", code)
        }
        AgentSocketIO.setBlocking(fd, false)

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.acceptPendingConnections(listenFD: fd)
        }
        source.setCancelHandler {
            close(fd)
        }
        listenFD = fd
        acceptSource = source
        source.resume()
    }

    /// Stops listening, removes the socket file and cancels in-flight requests
    /// (they answer `agent_access_disabled`, even if the server is released
    /// right after).
    public func stop() {
        lock.lock()
        let source = acceptSource
        let tasks = Array(inflight.values)
        let inode = boundInode
        acceptSource = nil
        listenFD = -1
        boundInode = 0
        lock.unlock()

        source?.cancel()
        tasks.forEach { $0.cancel() }
        if inode != 0 {
            var info = stat()
            if lstat(socketPath, &info) == 0,
               (info.st_mode & S_IFMT) == S_IFSOCK,
               info.st_ino == inode {
                unlink(socketPath)
            }
        }
    }

    private func removeStaleSocketIfOwned() throws {
        var info = stat()
        guard lstat(socketPath, &info) == 0 else {
            if errno == ENOENT { return }
            throw AgentPathError.posix("lstat \(socketPath)", errno)
        }
        guard (info.st_mode & S_IFMT) == S_IFSOCK, info.st_uid == geteuid() else {
            throw AgentPathError.unsafeExistingFile(socketPath)
        }
        guard unlink(socketPath) == 0 else {
            throw AgentPathError.posix("unlink \(socketPath)", errno)
        }
    }

    private func acceptPendingConnections(listenFD: Int32) {
        while true {
            let clientFD = accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                return
            }
            AgentSocketIO.setCloseOnExec(clientFD)
            AgentSocketIO.setBlocking(clientFD, true)
            AgentSocketIO.setNoSigPipe(clientFD)
            AgentSocketIO.setTimeouts(clientFD, receive: requestReadTimeout, send: 5)
            admit(clientFD)
        }
    }

    private func admit(_ fd: Int32) {
        // The uid check happens before a single request byte is read.
        guard let peer = AgentPeerCredentials.describePeer(fd: fd) else {
            onRefusal?(nil, "peer credentials unavailable")
            close(fd)
            return
        }
        guard peer.uid == allowedUID else {
            onRefusal?(peer, "peer uid \(peer.uid) is not the app user")
            Self.respondAndClose(fd, .failure(.forbidden, "Only the GlassOTP user's own processes may connect."))
            return
        }

        lock.lock()
        let admitted = activeConnections < maxConcurrentConnections
        if admitted { activeConnections += 1 }
        lock.unlock()
        guard admitted else {
            onRefusal?(peer, "too many concurrent connections")
            Self.respondAndClose(fd, .failure(.busy, "Too many concurrent agent requests; retry shortly."))
            return
        }

        let deadline = Date().addingTimeInterval(requestReadTimeout)
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            let request: AgentRequest
            do {
                let line = try AgentSocketIO.readLine(fd: fd, maxBytes: AgentProtocol.maxRequestBytes, deadline: deadline)
                request = try AgentProtocol.makeDecoder().decode(AgentRequest.self, from: line)
            } catch {
                onRefusal?(peer, "unreadable request (\(error))")
                Self.respondAndClose(fd, .failure(.badRequest, "Malformed request."))
                finishConnection(id: nil)
                return
            }
            guard request.version == AgentProtocol.version else {
                onRefusal?(peer, "unsupported protocol version \(request.version)")
                Self.respondAndClose(fd, .failure(.badRequest, "Unsupported protocol version \(request.version)."))
                finishConnection(id: nil)
                return
            }

            let id = UUID()
            let handler = self.handler
            lock.lock()
            guard listenFD >= 0 else {
                // Stopped (kill switch) while this request was being read.
                lock.unlock()
                onRefusal?(peer, "agent access turned off")
                Self.respondAndClose(fd, .failure(.agentAccessDisabled, "Agent access was turned off."))
                finishConnection(id: nil)
                return
            }
            // The task answers and closes `fd` itself, so a server released
            // right after `stop()` still answers every in-flight request.
            let task = Task.detached(priority: .userInitiated) { [weak self] in
                let response = await handler(request, peer)
                Self.respondAndClose(fd, response)
                self?.finishConnection(id: id)
            }
            inflight[id] = task
            lock.unlock()
        }
    }

    private func finishConnection(id: UUID?) {
        lock.lock()
        if let id { inflight.removeValue(forKey: id) }
        activeConnections = max(0, activeConnections - 1)
        lock.unlock()
    }

    private static func respondAndClose(_ fd: Int32, _ response: AgentResponse) {
        if let line = try? AgentSocketIO.encodeLine(response) {
            try? AgentSocketIO.writeAll(fd: fd, data: line)
        }
        close(fd)
    }
}
