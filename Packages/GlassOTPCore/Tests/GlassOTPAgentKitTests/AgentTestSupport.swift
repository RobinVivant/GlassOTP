import Darwin
import Foundation
@testable import GlassOTPAgentKit

/// Manually advanced clock; `sleep` moves time forward instead of waiting.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    private var onSleep: (@Sendable (TimeInterval) async throws -> Void)?

    init(_ seconds: TimeInterval) {
        current = Date(timeIntervalSince1970: seconds)
    }

    var now: Date {
        lock.withLock { current }
    }

    func advance(_ seconds: TimeInterval) {
        lock.withLock { current = current.addingTimeInterval(seconds) }
    }

    func setOnSleep(_ hook: @escaping @Sendable (TimeInterval) async throws -> Void) {
        lock.withLock { onSleep = hook }
    }

    func sleep(_ seconds: TimeInterval) async throws {
        let hook = lock.withLock { onSleep }
        try await hook?(seconds)
        advance(seconds)
    }
}

actor FakeVaultBackend: AgentVaultBackend {
    private(set) var settings: AgentAccessSettings
    private(set) var accounts: [AgentAccountDescriptor]?
    private(set) var served: [AgentServeEvent] = []
    private(set) var generated: [(UUID, UInt64)] = []
    private var revokeOnGenerate = false

    init(settings: AgentAccessSettings, accounts: [AgentAccountDescriptor]?) {
        self.settings = settings
        self.accounts = accounts
    }

    func setSettings(_ settings: AgentAccessSettings) {
        self.settings = settings
    }

    /// Makes `generateCode` throw as the app does when access was just turned off.
    func setRevokeOnGenerate(_ revoke: Bool) {
        revokeOnGenerate = revoke
    }

    func agentSettings() async -> AgentAccessSettings { settings }

    func agentAccounts() async -> [AgentAccountDescriptor]? { accounts }

    func generateCode(accountID: UUID, counter: UInt64) async throws -> String {
        if revokeOnGenerate { throw AgentBackendError.accessRevoked }
        generated.append((accountID, counter))
        return Self.code(for: counter)
    }

    func agentDidServe(_ event: AgentServeEvent) async {
        served.append(event)
    }

    nonisolated static func code(for counter: UInt64) -> String {
        String(format: "%06llu", (counter &* 7919) % 1_000_000)
    }
}

enum AgentFixtures {
    static let jumpCloudID = UUID(uuidString: "11111111-1111-4111-8111-111111111111")!
    static let githubID = UUID(uuidString: "22222222-2222-4222-8222-222222222222")!
    static let hotpID = UUID(uuidString: "33333333-3333-4333-8333-333333333333")!
    static let awsID = UUID(uuidString: "44444444-4444-4444-8444-444444444444")!

    static let jumpCloud = AgentAccountDescriptor(
        id: jumpCloudID, issuer: "JumpCloud", label: "dev@example.com",
        displayName: "JumpCloud", isTOTP: true, isSupported: true, digits: 6, period: 30
    )
    static let github = AgentAccountDescriptor(
        id: githubID, issuer: "GitHub", label: "dev",
        displayName: "GitHub", isTOTP: true, isSupported: true, digits: 6, period: 30
    )
    static let hotp = AgentAccountDescriptor(
        id: hotpID, issuer: "Bank", label: "card",
        displayName: "Bank", isTOTP: false, isSupported: true, digits: 6, period: 30
    )
    static let aws = AgentAccountDescriptor(
        id: awsID, issuer: "Amazon Web Services", label: "root@example.com",
        displayName: "Amazon Web Services", isTOTP: true, isSupported: true, digits: 6, period: 30
    )

    static let all = [jumpCloud, github, hotp, aws]

    static func settings(_ ids: Set<UUID>, enabled: Bool = true) -> AgentAccessSettings {
        AgentAccessSettings(isEnabled: enabled, enabledAccountIDs: ids)
    }

    static let peer = AgentPeerInfo(uid: geteuid(), gid: getegid(), pid: 4242, path: "/usr/bin/test-agent")
}

/// A short private scratch directory (Unix socket paths are limited to 103 bytes).
final class ScratchDirectory: @unchecked Sendable {
    let path: String

    init() {
        var bytes = [UInt8](repeating: 0, count: 4)
        arc4random_buf(&bytes, bytes.count)
        path = "/tmp/gotp-test-" + bytes.map { String(format: "%02x", $0) }.joined()
        mkdir(path, 0o700)
    }

    func sub(_ component: String) -> String {
        (path as NSString).appendingPathComponent(component)
    }

    func remove() {
        try? FileManager.default.removeItem(atPath: path)
    }
}

func fileMode(_ path: String) -> mode_t? {
    var info = stat()
    guard lstat(path, &info) == 0 else { return nil }
    return info.st_mode & 0o7777
}

func makeProcessor(
    backend: FakeVaultBackend,
    clock: TestClock,
    scratch: ScratchDirectory,
    scheduler: AgentCodeScheduler? = nil
) -> (AgentRequestProcessor, AgentAuditLog, AgentCodeFileWriter) {
    let audit = AgentAuditLog(path: scratch.sub("logs/agent-access.log"))
    let writer = AgentCodeFileWriter(directory: scratch.sub("codes"), now: { clock.now })
    let processor = AgentRequestProcessor(
        backend: backend,
        scheduler: scheduler ?? AgentCodeScheduler(now: { clock.now }),
        codeWriter: writer,
        auditLog: audit,
        now: { clock.now },
        sleep: { try await clock.sleep($0) }
    )
    return (processor, audit, writer)
}
