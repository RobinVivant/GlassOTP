import Darwin
import Foundation
import Testing
@testable import GlassOTPAgentKit

/// Records handler calls and refusals from the socket server.
final class SocketProbe: @unchecked Sendable {
    private let lock = NSLock()
    private var handledPeers: [AgentPeerInfo] = []
    private var refusalReasons: [String] = []

    var handled: [AgentPeerInfo] { lock.withLock { handledPeers } }
    var refusals: [String] { lock.withLock { refusalReasons } }

    func recordHandled(_ peer: AgentPeerInfo) { lock.withLock { handledPeers.append(peer) } }
    func recordRefusal(_ reason: String) { lock.withLock { refusalReasons.append(reason) } }

    func makeServer(path: String, allowedUID: uid_t = geteuid()) -> AgentSocketServer {
        AgentSocketServer(
            socketPath: path,
            allowedUID: allowedUID,
            requestReadTimeout: 2,
            onRefusal: { [self] _, reason in recordRefusal(reason) },
            handler: { [self] request, peer in
                recordHandled(peer)
                return AgentResponse(ok: true, accounts: request.op == .list ? [] : nil)
            }
        )
    }
}

/// Sends raw bytes and reads one response line, bypassing the client's checks.
func rawExchange(path: String, payload: Data) throws -> AgentResponse {
    var address = try AgentSocketIO.makeAddress(path: path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    #expect(fd >= 0)
    defer { close(fd) }
    AgentSocketIO.setNoSigPipe(fd)
    AgentSocketIO.setTimeouts(fd, receive: 5, send: 5)
    let connected = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    #expect(connected == 0)
    try? AgentSocketIO.writeAll(fd: fd, data: payload)
    let line = try AgentSocketIO.readLine(fd: fd, maxBytes: AgentProtocol.maxResponseBytes)
    return try AgentProtocol.makeDecoder().decode(AgentResponse.self, from: line)
}

@Suite(.serialized)
struct AgentSocketTests {
    @Test("Same-user round trip over a 0600 socket in a 0700 directory, with kernel peer credentials")
    func sameUserRoundTrip() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        let probe = SocketProbe()
        let server = probe.makeServer(path: path)
        try server.start()
        defer { server.stop() }

        #expect(fileMode(scratch.sub("agent")) == 0o700)
        #expect(fileMode(path) == 0o600)
        var info = stat()
        #expect(lstat(path, &info) == 0)
        #expect((info.st_mode & S_IFMT) == S_IFSOCK)
        #expect(info.st_uid == geteuid())

        let response = try await AgentSocketClient(socketPath: path).send(AgentRequest(op: .list), timeout: 5)
        #expect(response.ok)
        let peer = try #require(probe.handled.first)
        #expect(peer.uid == geteuid())
        #expect(peer.pid == getpid())
        #expect(peer.path == AgentPeerCredentials.executablePath(pid: getpid()))
    }

    @Test("A peer with another uid is refused before its request is read or handled")
    func otherUIDIsRefused() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        let probe = SocketProbe()
        // Simulates a different local user: the server only admits `allowedUID`.
        let server = probe.makeServer(path: path, allowedUID: geteuid() &+ 4242)
        try server.start()
        defer { server.stop() }

        let response = try await AgentSocketClient(socketPath: path).send(AgentRequest(op: .list), timeout: 5)
        #expect(!response.ok)
        #expect(response.error == .forbidden)
        #expect(probe.handled.isEmpty)
        #expect(probe.refusals.count == 1)
    }

    @Test("Malformed, oversized and wrong-version requests are rejected without reaching the handler")
    func badRequests() throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        let probe = SocketProbe()
        let server = probe.makeServer(path: path)
        try server.start()
        defer { server.stop() }

        let garbage = try rawExchange(path: path, payload: Data("not json\n".utf8))
        #expect(garbage.error == .badRequest)

        let oversized = try rawExchange(path: path, payload: Data(repeating: 0x41, count: AgentProtocol.maxRequestBytes + 10))
        #expect(oversized.error == .badRequest)

        var request = AgentRequest(op: .list)
        request.version = 99
        let wrongVersion = try rawExchange(path: path, payload: try AgentSocketIO.encodeLine(request))
        #expect(wrongVersion.error == .badRequest)
        #expect(probe.handled.isEmpty)
        #expect(probe.refusals.count == 3)
        #expect(probe.refusals.last == "unsupported protocol version 99")
    }

    @Test("The kill switch answers a waiting request even when the server is released right after stop()")
    func killSwitchAnswersWaitingRequest() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        let probe = SocketProbe()
        var server: AgentSocketServer? = AgentSocketServer(socketPath: path, requestReadTimeout: 2) { _, peer in
            probe.recordHandled(peer)
            do {
                try await Task.sleep(nanoseconds: 30_000_000_000)
            } catch {
                return .failure(.agentAccessDisabled, "Agent access was turned off while this request waited.")
            }
            return AgentResponse(ok: true)
        }
        try server?.start()

        let client = Task {
            try await AgentSocketClient(socketPath: path).send(AgentRequest(op: .list), timeout: 20)
        }
        let waitLimit = Date().addingTimeInterval(5)
        while probe.handled.isEmpty, Date() < waitLimit {
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        #expect(probe.handled.count == 1)

        let stoppedAt = Date()
        server?.stop()
        server = nil // the app drops its only reference right after stop()
        let response = try await client.value
        #expect(response.error == .agentAccessDisabled)
        #expect(Date().timeIntervalSince(stoppedAt) < 3)
        #expect(fileMode(path) == nil)
    }

    @Test("A peer that trickles bytes is cut off at the whole-request deadline")
    func tricklingPeerIsCutOff() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        let probe = SocketProbe()
        let server = probe.makeServer(path: path) // 2 s request deadline
        try server.start()
        defer { server.stop() }

        var address = try AgentSocketIO.makeAddress(path: path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(fd >= 0)
        defer { close(fd) }
        AgentSocketIO.setNoSigPipe(fd)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(connected == 0)

        // One byte every 0.4 s never trips a per-read timeout; only the
        // whole-request deadline ends it.
        let started = Date()
        var byte: UInt8 = 0x7B
        while Date().timeIntervalSince(started) < 10, probe.refusals.isEmpty {
            _ = write(fd, &byte, 1)
            try await Task.sleep(nanoseconds: 400_000_000)
        }
        #expect(Date().timeIntervalSince(started) < 4)
        #expect(probe.refusals.first?.hasPrefix("unreadable request") == true)
        AgentSocketIO.setTimeouts(fd, receive: 5, send: 5)
        let line = try AgentSocketIO.readLine(fd: fd, maxBytes: AgentProtocol.maxResponseBytes)
        let response = try AgentProtocol.makeDecoder().decode(AgentResponse.self, from: line)
        #expect(response.error == .badRequest)
        #expect(probe.handled.isEmpty)
    }

    @Test("A non-socket file at the socket path is never replaced")
    func refusesToReplaceRegularFile() throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        try AgentPaths.ensurePrivateDirectory(scratch.sub("agent"))
        FileManager.default.createFile(atPath: path, contents: Data("keep".utf8))
        let server = SocketProbe().makeServer(path: path)
        #expect(throws: AgentPathError.unsafeExistingFile(path)) {
            try server.start()
        }
        #expect(try String(contentsOfFile: path, encoding: .utf8) == "keep")
    }

    @Test("A socket directory that is a symlink is refused")
    func refusesSymlinkedSocketDirectory() throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        mkdir(scratch.sub("real"), 0o700)
        symlink(scratch.sub("real"), scratch.sub("agent"))
        let server = SocketProbe().makeServer(path: scratch.sub("agent/agent.sock"))
        #expect(throws: AgentPathError.notADirectory(scratch.sub("agent"))) {
            try server.start()
        }
    }

    @Test("Stopping the server (the kill switch) removes the socket; clients then get app-not-reachable")
    func stopRemovesSocket() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        let server = SocketProbe().makeServer(path: path)
        try server.start()
        #expect(server.isRunning)
        server.stop()
        #expect(!server.isRunning)
        #expect(fileMode(path) == nil)

        await #expect(throws: AgentClientError.appNotReachable(path)) {
            _ = try await AgentSocketClient(socketPath: path).send(AgentRequest(op: .list), timeout: 2)
        }
    }

    @Test("The client refuses a socket path that is a regular file")
    func clientRefusesNonSocket() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent.sock")
        FileManager.default.createFile(atPath: path, contents: Data())
        await #expect(throws: AgentClientError.untrustedSocket(path)) {
            _ = try await AgentSocketClient(socketPath: path).send(AgentRequest(op: .list), timeout: 2)
        }
    }

    @Test("The listener is an AF_UNIX stream socket bound to the private path, not a network socket")
    func listenerIsUnixDomain() throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let path = scratch.sub("agent/agent.sock")
        let server = SocketProbe().makeServer(path: path)
        try server.start()
        defer { server.stop() }

        let fd = server.listeningDescriptor
        #expect(fd >= 0)
        var address = sockaddr_un()
        var length = socklen_t(MemoryLayout<sockaddr_un>.size)
        let result = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        #expect(result == 0)
        #expect(address.sun_family == sa_family_t(AF_UNIX))
        let boundPath = withUnsafeBytes(of: address.sun_path) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        #expect(boundPath == path)

        var type: Int32 = 0
        var typeLength = socklen_t(MemoryLayout<Int32>.size)
        #expect(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeLength) == 0)
        #expect(type == SOCK_STREAM)
    }
}
