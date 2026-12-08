import Foundation
import Testing
@testable import GlassOTPAgentKit

final class StubAgentClient: AgentServiceClient, @unchecked Sendable {
    private let lock = NSLock()
    private var sent: [AgentRequest] = []
    private let respond: @Sendable (AgentRequest) throws -> AgentResponse

    init(respond: @escaping @Sendable (AgentRequest) throws -> AgentResponse) {
        self.respond = respond
    }

    var requests: [AgentRequest] { lock.withLock { sent } }

    func send(_ request: AgentRequest, timeout: TimeInterval) async throws -> AgentResponse {
        lock.withLock { sent.append(request) }
        return try respond(request)
    }
}

private func call(_ server: AgentMCPServer, _ message: [String: Any]) async throws -> [String: Any] {
    let line = try JSONSerialization.data(withJSONObject: message)
    let response = try #require(await server.handle(line: line))
    return try #require(try JSONSerialization.jsonObject(with: response) as? [String: Any])
}

private func toolText(_ response: [String: Any]) -> (text: String, isError: Bool)? {
    guard let result = response["result"] as? [String: Any],
          let content = result["content"] as? [[String: Any]],
          let text = content.first?["text"] as? String else { return nil }
    return (text, result["isError"] as? Bool ?? false)
}

struct AgentMCPServerTests {
    static let summary = AgentAccountSummary(
        id: AgentFixtures.jumpCloudID, name: "JumpCloud", issuer: "JumpCloud",
        label: "dev@example.com", digits: 6, period: 30
    )

    @Test("initialize negotiates a supported protocol version and records the client name")
    func initialize() async throws {
        let client = StubAgentClient { _ in AgentResponse(ok: true, accounts: []) }
        let server = AgentMCPServer(client: client, serverVersion: "9.9.9")
        let response = try await call(server, [
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": ["protocolVersion": "2025-06-18", "capabilities": [:], "clientInfo": ["name": "claude-code", "version": "1"]],
        ])
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["protocolVersion"] as? String == "2025-06-18")
        #expect((result["serverInfo"] as? [String: Any])?["name"] as? String == "glassotp")

        let fallback = try await call(server, [
            "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": ["protocolVersion": "1999-01-01"],
        ])
        #expect((fallback["result"] as? [String: Any])?["protocolVersion"] as? String == AgentMCPServer.supportedProtocolVersions[0])

        _ = try await call(server, [
            "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": ["name": "list_otp_accounts", "arguments": [:]],
        ])
        #expect(client.requests.last?.client == "mcp:claude-code")
    }

    @Test("tools/list exposes get_otp and list_otp_accounts")
    func listsTools() async throws {
        let server = AgentMCPServer(client: StubAgentClient { _ in AgentResponse(ok: true) }, serverVersion: "1")
        let response = try await call(server, ["jsonrpc": "2.0", "id": "a", "method": "tools/list"])
        let tools = try #require((response["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        #expect(tools.compactMap { $0["name"] as? String } == ["get_otp", "list_otp_accounts"])
        #expect(response["id"] as? String == "a")
    }

    @Test("get_otp defaults to file delivery and its text names the path, never the code")
    func getCodeFileDelivery() async throws {
        let expiry = Date(timeIntervalSince1970: 1020)
        let client = StubAgentClient { request in
            AgentResponse(
                ok: true, account: Self.summary, delivery: request.delivery,
                path: "/private/var/folders/x/T/glassotp-agent/otp-abc.txt",
                validFrom: Date(timeIntervalSince1970: 990), expiresAt: expiry, waitedSeconds: 0
            )
        }
        let server = AgentMCPServer(client: client, serverVersion: "1", now: { Date(timeIntervalSince1970: 1000) })
        let response = try await call(server, [
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": ["name": "get_otp", "arguments": ["account": "JumpCloud", "timeout_seconds": 30]],
        ])
        let (text, isError) = try #require(toolText(response))
        #expect(!isError)
        #expect(text.contains("/private/var/folders/x/T/glassotp-agent/otp-abc.txt"))
        #expect(text.contains("about 20 s left"))
        #expect(text.contains("SAML2AWS_MFA_TOKEN=\"$(cat '/private/var/folders/x/T/glassotp-agent/otp-abc.txt')\""))
        let sent = try #require(client.requests.first)
        #expect(sent.delivery == .file)
        #expect(sent.account == "JumpCloud")
        #expect(sent.timeoutSeconds == 30)
    }

    @Test("get_otp returns the code itself only for delivery inline")
    func getCodeInline() async throws {
        let client = StubAgentClient { request in
            AgentResponse(ok: true, account: Self.summary, delivery: request.delivery, code: "123456",
                          expiresAt: Date(timeIntervalSince1970: 1020))
        }
        let server = AgentMCPServer(client: client, serverVersion: "1", now: { Date(timeIntervalSince1970: 1000) })
        let response = try await call(server, [
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": ["name": "get_otp", "arguments": ["delivery": "inline"]],
        ])
        let (text, _) = try #require(toolText(response))
        #expect(text.contains("123456"))
        #expect(client.requests.first?.delivery == .inline)
    }

    @Test("Refusals surface as tool errors with the retry hint")
    func refusalIsToolError() async throws {
        let client = StubAgentClient { _ in .failure(.rateLimited, "Next window too far.", retryAfterSeconds: 12) }
        let server = AgentMCPServer(client: client, serverVersion: "1")
        let response = try await call(server, [
            "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": ["name": "get_otp", "arguments": [:]],
        ])
        let (text, isError) = try #require(toolText(response))
        #expect(isError)
        #expect(text.contains("rate_limited"))
        #expect(text.contains("retry after 12 s"))
    }

    @Test("An unreachable app is a tool error, not a protocol error")
    func unreachableApp() async throws {
        let client = StubAgentClient { _ in throw AgentClientError.appNotReachable("/x/agent.sock") }
        let server = AgentMCPServer(client: client, serverVersion: "1")
        let response = try await call(server, [
            "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": ["name": "get_otp", "arguments": [:]],
        ])
        let (_, isError) = try #require(toolText(response))
        #expect(isError)
    }

    @Test("Notifications get no reply; unknown methods and bad JSON get JSON-RPC errors")
    func protocolEdges() async throws {
        let server = AgentMCPServer(client: StubAgentClient { _ in AgentResponse(ok: true) }, serverVersion: "1")
        let notification = try JSONSerialization.data(withJSONObject: ["jsonrpc": "2.0", "method": "notifications/initialized"])
        #expect(await server.handle(line: notification) == nil)
        #expect(await server.handle(line: Data("   ".utf8)) == nil)

        let unknown = try await call(server, ["jsonrpc": "2.0", "id": 11, "method": "resources/list"])
        #expect((unknown["error"] as? [String: Any])?["code"] as? Int == -32601)

        let parse = try #require(await server.handle(line: Data("{nope".utf8)))
        let parsed = try #require(try JSONSerialization.jsonObject(with: parse) as? [String: Any])
        #expect((parsed["error"] as? [String: Any])?["code"] as? Int == -32700)

        let unknownTool = try await call(server, [
            "jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": ["name": "rm_rf", "arguments": [:]],
        ])
        #expect((unknownTool["error"] as? [String: Any])?["code"] as? Int == -32602)
    }

    @Test("Batches get an array of responses; non-object messages get Invalid Request")
    func batchesAndInvalidRequests() async throws {
        let server = AgentMCPServer(client: StubAgentClient { _ in AgentResponse(ok: true) }, serverVersion: "1")
        let batch = try JSONSerialization.data(withJSONObject: [
            ["jsonrpc": "2.0", "id": 1, "method": "ping"],
            ["jsonrpc": "2.0", "method": "notifications/initialized"],
            ["jsonrpc": "2.0", "id": 2, "method": "tools/list"],
        ])
        let reply = try #require(await server.handle(line: batch))
        let array = try #require(try JSONSerialization.jsonObject(with: reply) as? [[String: Any]])
        #expect(array.compactMap { $0["id"] as? Int } == [1, 2])

        for raw in ["42", "[]", "\"x\""] {
            let response = try #require(await server.handle(line: Data(raw.utf8)))
            let object = try #require(try JSONSerialization.jsonObject(with: response) as? [String: Any])
            #expect((object["error"] as? [String: Any])?["code"] as? Int == -32600)
        }
        let onlyNotifications = try JSONSerialization.data(withJSONObject: [["jsonrpc": "2.0", "method": "notifications/initialized"]])
        #expect(await server.handle(line: onlyNotifications) == nil)
    }

    @Test("stdin is split on LF only, so U+2028 inside a JSON string keeps the message whole")
    func lineSeparatorInsideString() async throws {
        let client = StubAgentClient { _ in .failure(.accountNotFound, "none") }
        let server = AgentMCPServer(client: client, serverVersion: "1")
        let input = Pipe()
        let output = Pipe()
        let message = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_otp\",\"arguments\":{\"account\":\"a\u{2028}b\"}}}\n"
        try input.fileHandleForWriting.write(contentsOf: Data(message.utf8))
        try input.fileHandleForWriting.close()
        await server.run(input: input.fileHandleForReading, output: output.fileHandleForWriting)
        try output.fileHandleForWriting.close()

        let lines = output.fileHandleForReading.readDataToEndOfFile().split(separator: 0x0A)
        #expect(lines.count == 1)
        let first = try #require(lines.first)
        let object = try #require(try JSONSerialization.jsonObject(with: Data(first)) as? [String: Any])
        #expect(object["id"] as? Int == 2)
        #expect(client.requests.first?.account == "a\u{2028}b")
    }

    @Test("The MCP server talks to the app over the real socket end to end")
    func endToEndOverSocket() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let clock = TestClock(Date().timeIntervalSince1970)
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: clock, scratch: scratch)
        let path = scratch.sub("agent/agent.sock")
        let server = AgentSocketServer(socketPath: path) { request, peer in
            await processor.handle(request, peer: peer)
        }
        try server.start()
        defer { server.stop() }

        let mcp = AgentMCPServer(client: AgentSocketClient(socketPath: path), serverVersion: "1", now: { clock.now })
        let response = try await call(mcp, [
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": ["name": "get_otp", "arguments": ["account": "jumpcloud", "min_validity_seconds": 0]],
        ])
        let (text, isError) = try #require(toolText(response))
        #expect(!isError, "\(text)")
        let served = try #require(await backend.generated.first)
        #expect(!text.contains(FakeVaultBackend.code(for: served.1)))
        #expect(text.contains(scratch.sub("codes")))
    }
}
