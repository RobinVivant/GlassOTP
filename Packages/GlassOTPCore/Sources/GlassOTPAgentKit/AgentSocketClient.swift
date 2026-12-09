import Darwin
import Foundation

public enum AgentClientError: Error, Equatable, Sendable, LocalizedError {
    case appNotReachable(String)
    case untrustedSocket(String)
    case untrustedServer
    case timedOut
    case malformedResponse
    case io(String)

    public var errorDescription: String? {
        switch self {
        case .appNotReachable(let path):
            return "GlassOTP agent access is not available at \(path). Open GlassOTP and turn on Agent Access (menu bar icon -> Settings -> Agent Access)."
        case .untrustedSocket(let path):
            return "Refusing \(path): it is not a socket owned by the current user."
        case .untrustedServer:
            return "Refusing the agent socket: the listening process does not run as the current user."
        case .timedOut:
            return "Timed out waiting for GlassOTP."
        case .malformedResponse:
            return "GlassOTP sent an unreadable response."
        case .io(let detail):
            return "Agent socket I/O failed: \(detail)"
        }
    }
}

public protocol AgentServiceClient: Sendable {
    func send(_ request: AgentRequest, timeout: TimeInterval) async throws -> AgentResponse
}

public struct AgentSocketClient: AgentServiceClient {
    public let socketPath: String

    public init(socketPath: String = AgentPaths.clientSocketPath()) {
        self.socketPath = socketPath
    }

    public func send(_ request: AgentRequest, timeout: TimeInterval) async throws -> AgentResponse {
        let path = socketPath
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result {
                    try Self.sendBlocking(request, socketPath: path, timeout: timeout)
                })
            }
        }
    }

    public static func sendBlocking(_ request: AgentRequest, socketPath: String, timeout: TimeInterval) throws -> AgentResponse {
        var info = stat()
        guard lstat(socketPath, &info) == 0 else {
            throw AgentClientError.appNotReachable(socketPath)
        }
        guard (info.st_mode & S_IFMT) == S_IFSOCK, info.st_uid == geteuid() else {
            throw AgentClientError.untrustedSocket(socketPath)
        }

        var address = try AgentSocketIO.makeAddress(path: socketPath)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentClientError.io("socket: \(String(cString: strerror(errno)))") }
        defer { close(fd) }
        AgentSocketIO.setCloseOnExec(fd)
        AgentSocketIO.setNoSigPipe(fd)

        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else {
            if errno == ENOENT || errno == ECONNREFUSED {
                throw AgentClientError.appNotReachable(socketPath)
            }
            throw AgentClientError.io("connect: \(String(cString: strerror(errno)))")
        }
        guard let serverIDs = AgentPeerCredentials.peerIDs(fd: fd), serverIDs.uid == geteuid() else {
            throw AgentClientError.untrustedServer
        }

        AgentSocketIO.setTimeouts(fd, receive: timeout, send: 5)
        do {
            try AgentSocketIO.writeAll(fd: fd, data: AgentSocketIO.encodeLine(request))
            let line = try AgentSocketIO.readLine(fd: fd, maxBytes: AgentProtocol.maxResponseBytes)
            guard let response = try? AgentProtocol.makeDecoder().decode(AgentResponse.self, from: line) else {
                throw AgentClientError.malformedResponse
            }
            return response
        } catch let error as AgentSocketIOError {
            switch error {
            case .timedOut:
                throw AgentClientError.timedOut
            case .tooLarge, .closedBeforeLine:
                throw AgentClientError.malformedResponse
            case .posix(let operation, let code):
                throw AgentClientError.io("\(operation): \(String(cString: strerror(code)))")
            }
        }
    }
}
