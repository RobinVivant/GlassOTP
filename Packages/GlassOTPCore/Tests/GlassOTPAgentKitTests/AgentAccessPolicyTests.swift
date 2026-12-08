import Darwin
import Foundation
import Testing
@testable import GlassOTPAgentKit

struct AgentAccessPolicyTests {
    @Test("Settings default to agent access off with no account opted in")
    func defaultsAreOff() throws {
        let defaults = AgentAccessSettings()
        #expect(!defaults.isEnabled)
        #expect(defaults.enabledAccountIDs.isEmpty)
        let decoded = try JSONDecoder().decode(AgentAccessSettings.self, from: Data("{}".utf8))
        #expect(decoded == AgentAccessSettings())
    }

    @Test("The master switch off refuses every request and writes no code file")
    func masterSwitchOff() async {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(
            settings: AgentFixtures.settings([AgentFixtures.jumpCloudID], enabled: false),
            accounts: AgentFixtures.all
        )
        let (processor, _, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)

        let code = await processor.handle(AgentRequest(op: .code, account: "JumpCloud"), peer: AgentFixtures.peer)
        let list = await processor.handle(AgentRequest(op: .list), peer: AgentFixtures.peer)
        #expect(code.error == .agentAccessDisabled)
        #expect(list.error == .agentAccessDisabled)
        #expect((try? FileManager.default.contentsOfDirectory(atPath: scratch.sub("codes"))) == nil)
        #expect(await backend.generated.isEmpty)
    }

    @Test("Only opted-in TOTP accounts are listed or served; others look absent")
    func onlyOptedInAccounts() async {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(
            settings: AgentFixtures.settings([AgentFixtures.jumpCloudID, AgentFixtures.hotpID]),
            accounts: AgentFixtures.all
        )
        let (processor, _, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)

        let list = await processor.handle(AgentRequest(op: .list), peer: AgentFixtures.peer)
        #expect(list.accounts?.map(\.id) == [AgentFixtures.jumpCloudID])

        let github = await processor.handle(AgentRequest(op: .code, account: "GitHub"), peer: AgentFixtures.peer)
        #expect(github.error == .accountNotFound)
        #expect(github.message?.contains("GitHub") == true) // echoes the query only
        #expect(github.message?.contains("Enabled: JumpCloud") == true)

        let byID = await processor.handle(AgentRequest(op: .code, account: AgentFixtures.githubID.uuidString), peer: AgentFixtures.peer)
        #expect(byID.error == .accountNotFound)

        let hotp = await processor.handle(AgentRequest(op: .code, account: "Bank"), peer: AgentFixtures.peer)
        #expect(hotp.error == .accountNotFound)
        #expect(await backend.generated.isEmpty)
    }

    @Test("No opted-in account gives an actionable message")
    func nothingOptedIn() async {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)
        let response = await processor.handle(AgentRequest(op: .code), peer: AgentFixtures.peer)
        #expect(response.error == .accountNotFound)
        #expect(response.message?.contains("Settings -> Agent Access") == true)
    }

    @Test("Account matching: single default, issuer, label, id, partial and ambiguity")
    func accountMatching() {
        let servable = [AgentFixtures.jumpCloud, AgentFixtures.github, AgentFixtures.aws]
        #expect(AgentAccountMatcher.resolve(query: nil, in: [AgentFixtures.jumpCloud]) == .found(AgentFixtures.jumpCloud))
        #expect(AgentAccountMatcher.resolve(query: "", in: servable) == .ambiguous(candidates: ["JumpCloud", "GitHub", "Amazon Web Services"]))
        #expect(AgentAccountMatcher.resolve(query: "jumpcloud", in: servable) == .found(AgentFixtures.jumpCloud))
        #expect(AgentAccountMatcher.resolve(query: "JumpCloud:dev@example.com", in: servable) == .found(AgentFixtures.jumpCloud))
        #expect(AgentAccountMatcher.resolve(query: AgentFixtures.awsID.uuidString.lowercased(), in: servable) == .found(AgentFixtures.aws))
        #expect(AgentAccountMatcher.resolve(query: "amazon", in: servable) == .found(AgentFixtures.aws))
        #expect(AgentAccountMatcher.resolve(query: "example.com", in: servable) == .ambiguous(candidates: ["JumpCloud", "Amazon Web Services"]))
        #expect(AgentAccountMatcher.resolve(query: "gitlab", in: servable) == .notFound(available: ["JumpCloud", "GitHub", "Amazon Web Services"]))
    }

    @Test("File delivery writes a new 0600 file in a 0700 directory and never returns the code")
    func fileDelivery() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)

        let response = await processor.handle(AgentRequest(op: .code, account: "JumpCloud"), peer: AgentFixtures.peer)
        #expect(response.ok)
        #expect(response.delivery == .file)
        #expect(response.code == nil)
        let path = try #require(response.path)
        #expect(path.hasPrefix(scratch.sub("codes") + "/otp-"))
        #expect(fileMode(path) == 0o600)
        #expect(fileMode(scratch.sub("codes")) == 0o700)
        #expect(try String(contentsOfFile: path, encoding: .utf8) == FakeVaultBackend.code(for: 33))
        #expect(response.expiresAt == Date(timeIntervalSince1970: 1020))

        let encoded = String(decoding: try AgentProtocol.makeEncoder().encode(response), as: UTF8.self)
        #expect(!encoded.contains(FakeVaultBackend.code(for: 33)))
        #expect(await backend.served.count == 1)
    }

    @Test("Inline delivery returns the code only when asked")
    func inlineDelivery() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)
        let response = await processor.handle(AgentRequest(op: .code, delivery: .inline), peer: AgentFixtures.peer)
        #expect(response.code == FakeVaultBackend.code(for: 33))
        #expect(response.path == nil)
    }

    @Test("Turning agent access off while a request waits cancels it")
    func killSwitchWhileWaiting() async {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let clock = TestClock(1000)
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: clock, scratch: scratch)

        _ = await processor.handle(AgentRequest(op: .code, delivery: .inline), peer: AgentFixtures.peer)
        clock.setOnSleep { _ in
            await backend.setSettings(AgentFixtures.settings([AgentFixtures.jumpCloudID], enabled: false))
        }
        let waiting = await processor.handle(AgentRequest(op: .code, delivery: .inline), peer: AgentFixtures.peer)
        #expect(waiting.error == .agentAccessDisabled)
        #expect(waiting.code == nil)
        #expect(await backend.generated.count == 1)
    }

    @Test("A revoke that lands with code generation refuses the request and writes no file")
    func revokeAtGeneration() async {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        await backend.setRevokeOnGenerate(true)
        let (processor, _, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)
        let response = await processor.handle(AgentRequest(op: .code), peer: AgentFixtures.peer)
        #expect(response.error == .agentAccessDisabled)
        #expect(response.path == nil && response.code == nil)
        #expect(((try? FileManager.default.contentsOfDirectory(atPath: scratch.sub("codes"))) ?? []).isEmpty)
        #expect(await backend.served.isEmpty)
    }

    @Test("When the audit log cannot be written, the code is withheld and its file removed")
    func auditFailureWithholdsCode() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, audit, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)
        try FileManager.default.createDirectory(atPath: audit.path, withIntermediateDirectories: true)

        let file = await processor.handle(AgentRequest(op: .code, delivery: .file), peer: AgentFixtures.peer)
        #expect(file.error == .internalError)
        #expect(file.path == nil)
        #expect(((try? FileManager.default.contentsOfDirectory(atPath: scratch.sub("codes"))) ?? []).isEmpty)

        let inline = await processor.handle(
            AgentRequest(op: .code, delivery: .inline, minValiditySeconds: 0, timeoutSeconds: 60),
            peer: AgentFixtures.peer
        )
        #expect(inline.error == .internalError)
        #expect(inline.code == nil)
        #expect(await backend.served.isEmpty)
    }

    @Test("The audit log records every outcome with the peer, is 0600, and never holds a code")
    func auditLog() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, audit, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)

        _ = await processor.handle(AgentRequest(op: .code, delivery: .inline, client: "mcp:test\u{7}\nclient"), peer: AgentFixtures.peer)
        _ = await processor.handle(AgentRequest(op: .code, delivery: .file), peer: AgentFixtures.peer)
        _ = await processor.handle(AgentRequest(op: .code, account: "GitHub"), peer: AgentFixtures.peer)

        let contents = try String(contentsOfFile: audit.path, encoding: .utf8)
        let lines = contents.split(separator: "\n")
        #expect(lines.count == 3)
        #expect(!contents.contains(FakeVaultBackend.code(for: 33)))
        #expect(!contents.contains(FakeVaultBackend.code(for: 34)))
        #expect(fileMode(audit.path) == 0o600)
        #expect(fileMode((audit.path as NSString).deletingLastPathComponent) == 0o700)

        let entries = try lines.map { try AgentProtocol.makeDecoder().decode(AgentAuditEntry.self, from: Data($0.utf8)) }
        #expect(entries.map(\.result) == ["served", "served", "refused"])
        #expect(entries[2].reason == "account_not_found")
        #expect(entries[0].client == "mcp:testclient")
        #expect(entries[0].peer?.pid == 4242)
        #expect(entries[0].peer?.path == "/usr/bin/test-agent")
        #expect(entries[0].account == "JumpCloud")
    }

    @Test("Expired code files are swept")
    func sweepsExpiredFiles() throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let clock = TestClock(Date().timeIntervalSince1970)
        let writer = AgentCodeFileWriter(directory: scratch.sub("codes"), maxFileAge: 300, now: { clock.now })
        let path = try writer.write(code: "123456", expiresAt: clock.now.addingTimeInterval(30))
        #expect(FileManager.default.fileExists(atPath: path))
        writer.sweepExpired()
        #expect(FileManager.default.fileExists(atPath: path))
        clock.advance(400)
        writer.sweepExpired()
        #expect(!FileManager.default.fileExists(atPath: path))
    }

    @Test("A symlinked code directory is refused")
    func refusesSymlinkedDirectory() throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        mkdir(scratch.sub("elsewhere"), 0o755)
        symlink(scratch.sub("elsewhere"), scratch.sub("codes"))
        let writer = AgentCodeFileWriter(directory: scratch.sub("codes"))
        #expect(throws: AgentPathError.notADirectory(scratch.sub("codes"))) {
            _ = try writer.write(code: "123456", expiresAt: Date())
        }
    }
}
