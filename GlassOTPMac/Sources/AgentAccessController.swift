import AppKit
import Foundation
import GlassOTPAgentKit
import GlassOTPCore
import Observation
import Security

/// Persists `AgentAccessSettings` as a Data Protection Keychain item in the
/// app's own access group (this device only, never synced). Other processes
/// running as the same user cannot read or change it, unlike UserDefaults.
struct AgentAccessSettingsStore {
    static let service = "com.robinvivant.glassotp.agent"
    static let account = "agent-access-settings-v1"

    enum StoreError: LocalizedError {
        case keychain(OSStatus)
        case encoding

        var errorDescription: String? {
            switch self {
            case .keychain(let status):
                let detail = SecCopyErrorMessageString(status, nil) as String? ?? "status \(status)"
                return "Keychain error: \(detail)"
            case .encoding:
                return "Could not encode the agent access settings."
            }
        }
    }

    private var accessGroup: String? {
        guard let prefix = Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String else {
            return nil
        }
        let trimmed = prefix.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("$("), trimmed != ".",
              trimmed.rangeOfCharacter(from: .alphanumerics) != nil else {
            return nil
        }
        return trimmed + GlassOTPConstants.keychainAccessGroupSuffix
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecAttrSynchronizable as String: kCFBooleanFalse!,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    /// Returns the stored settings, defaults (everything off) when none are
    /// stored, or an error when the Keychain cannot be read.
    func load() -> Result<AgentAccessSettings, StoreError> {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data,
                  let settings = try? JSONDecoder().decode(AgentAccessSettings.self, from: data) else {
                return .success(AgentAccessSettings())
            }
            return .success(settings)
        case errSecItemNotFound:
            return .success(AgentAccessSettings())
        default:
            return .failure(.keychain(status))
        }
    }

    func save(_ settings: AgentAccessSettings) -> Result<Void, StoreError> {
        guard let data = try? JSONEncoder().encode(settings) else { return .failure(.encoding) }
        let query = baseQuery()
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add.merge(update) { _, new in new }
            status = SecItemAdd(add as CFDictionary, nil)
        }
        return status == errSecSuccess ? .success(()) : .failure(.keychain(status))
    }
}

/// The last code an agent fetched, for the settings screen.
struct AgentServeRecord: Equatable {
    var accountName: String
    var caller: String
    var date: Date
}

/// Owns local agent access: the opt-in settings, the Unix socket service and
/// the bridge from the service to the vault. The socket exists only while
/// agent access is on; turning it off (the kill switch) removes it.
@MainActor
@Observable
final class MacAgentAccessController {
    private(set) var settings = AgentAccessSettings()
    private(set) var isListening = false
    private(set) var statusMessage: String?
    private(set) var lastServe: AgentServeRecord?

    @ObservationIgnored weak var vault: MacVaultViewModel?
    @ObservationIgnored private let store = AgentAccessSettingsStore()
    @ObservationIgnored private var scheduler = AgentCodeScheduler()
    @ObservationIgnored private let auditLog = AgentAuditLog()
    @ObservationIgnored private var server: AgentSocketServer?
    @ObservationIgnored private var didLoad = false

    /// The running controller, so App Intents in this process can mark a
    /// window as used.
    static weak var active: MacAgentAccessController?

    /// Windows already used per account ([counter, period]), kept across
    /// launches so a restart never re-serves a code. Only the window that is
    /// current at launch is restored.
    static let usedWindowsKey = "glassotp.mac.agentUsedWindows"

    let socketPath = AgentPaths.defaultSocketPath()
    let auditLogPath = AgentPaths.defaultAuditLogPath()

    /// The bundled MCP server / CLI that agents launch.
    var cliPath: String {
        Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/glassotp-mcp").path
    }

    var isEnabled: Bool { settings.isEnabled }

    func isAccountEnabled(_ id: UUID) -> Bool {
        settings.enabledAccountIDs.contains(id)
    }

    /// Loads the settings and starts the service if it was on. Call once at launch.
    func start() {
        guard !didLoad else { return }
        didLoad = true
        Self.active = self
        // Seeded before the socket opens, so no request can race the restore.
        scheduler = AgentCodeScheduler(usedCounters: Self.restoredUsedWindows())
        switch store.load() {
        case .success(let loaded):
            settings = loaded
            statusMessage = nil
        case .failure(let error):
            settings = AgentAccessSettings()
            statusMessage = "Agent access stays off: \(error.localizedDescription)"
        }
        applyServerState()
    }

    func shutdown() {
        server?.stop()
        server = nil
        isListening = false
    }

    func setEnabled(_ enabled: Bool) {
        update { $0.isEnabled = enabled }
    }

    func setAccount(_ id: UUID, enabled: Bool) {
        update { settings in
            if enabled {
                settings.enabledAccountIDs.insert(id)
            } else {
                settings.enabledAccountIDs.remove(id)
            }
        }
    }

    func setShowHUDOnServe(_ show: Bool) {
        update { $0.showHUDOnServe = show }
    }

    /// A code the person copied in the app is never handed to an agent.
    func noteCodeUsedByPerson(accountID: UUID, period: Int, at date: Date) {
        let safePeriod = period > 0 ? period : 30
        let counter = UInt64(max(0, floor(date.timeIntervalSince1970))) / UInt64(safePeriod)
        rememberUsedWindow(accountID: accountID, counter: counter, period: safePeriod)
        let scheduler = self.scheduler
        Task { await scheduler.markUsed(accountID: accountID, counter: counter) }
    }

    func revealAuditLog() {
        let url = URL(fileURLWithPath: auditLogPath)
        if FileManager.default.fileExists(atPath: url.path) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            vault?.alertMessage = "No agent has connected yet. The log will be at \(auditLogPath)."
        }
    }

    func copyCLIPath() {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(cliPath, forType: .string)
    }

    // MARK: - Internals

    private func rememberUsedWindow(accountID: UUID, counter: UInt64, period: Int) {
        let now = Date().timeIntervalSince1970
        // Values are user-writable defaults: compute in Double so a planted
        // Int.max cannot overflow.
        var stored = (UserDefaults.standard.dictionary(forKey: Self.usedWindowsKey) as? [String: [Int]] ?? [:])
            .filter { _, value in
                value.count == 2 && value[0] >= 0 && value[1] > 0 && (Double(value[0]) + 1) * Double(value[1]) > now
            }
        if let existing = stored[accountID.uuidString], existing[0] >= Int(clamping: counter) { return }
        stored[accountID.uuidString] = [Int(clamping: counter), period]
        UserDefaults.standard.set(stored, forKey: Self.usedWindowsKey)
    }

    private static func restoredUsedWindows() -> [UUID: UInt64] {
        guard let stored = UserDefaults.standard.dictionary(forKey: usedWindowsKey) as? [String: [Int]] else {
            return [:]
        }
        let now = max(0, Date().timeIntervalSince1970)
        var restored: [UUID: UInt64] = [:]
        for (key, value) in stored {
            guard let id = UUID(uuidString: key), value.count == 2, value[0] >= 0, value[1] > 0 else { continue }
            // Restore only the window open right now: an older one no longer
            // matters, and a later one could only be planted to block access.
            guard Double(value[0]) == floor(now / Double(value[1])) else { continue }
            restored[id] = UInt64(value[0])
        }
        return restored
    }

    private func update(_ change: (inout AgentAccessSettings) -> Void) {
        var next = settings
        change(&next)
        guard next != settings else { return }
        let previous = settings
        switch store.save(next) {
        case .success:
            settings = next
            statusMessage = nil
        case .failure(let error):
            if previous.isEnabled && !next.isEnabled {
                // The kill switch always takes effect for this session.
                settings = next
                statusMessage = "Agent access is off for now, but saving failed (\(error.localizedDescription)). It may turn back on at next launch."
            } else {
                statusMessage = "Could not save agent access settings: \(error.localizedDescription)"
            }
        }
        applyServerState()
    }

    private func applyServerState() {
        if settings.isEnabled {
            guard server == nil else { return }
            let server = makeServer()
            do {
                try server.start()
                self.server = server
                isListening = true
            } catch {
                isListening = false
                statusMessage = "Agent access could not start: \(error.localizedDescription)"
            }
        } else {
            server?.stop()
            server = nil
            isListening = false
        }
    }

    private func makeServer() -> AgentSocketServer {
        let backend = MacAgentVaultBackend(
            settings: { [weak self] in self?.settings ?? AgentAccessSettings() },
            accounts: { [weak self] in self?.accountDescriptors() },
            generate: { [weak self] id, counter in
                guard let self else { throw AgentAccessError.accountUnavailable }
                // Checked in the same main-actor step as generation, so the
                // kill switch cannot land between the check and the code.
                guard self.settings.isEnabled, self.settings.enabledAccountIDs.contains(id) else {
                    throw AgentBackendError.accessRevoked
                }
                return try self.generateCode(accountID: id, counter: counter)
            },
            didServe: { [weak self] event in self?.didServe(event) }
        )
        let processor = AgentRequestProcessor(
            backend: backend,
            scheduler: scheduler,
            codeWriter: AgentCodeFileWriter(directory: AgentPaths.defaultCodeDirectory()),
            auditLog: auditLog
        )
        let auditLog = self.auditLog
        return AgentSocketServer(
            socketPath: socketPath,
            onRefusal: { peer, reason in
                auditLog.append(AgentAuditEntry(operation: "connect", result: "refused", reason: reason, peer: peer))
            },
            handler: { request, peer in
                await processor.handle(request, peer: peer)
            }
        )
    }

    private func accountDescriptors() -> [AgentAccountDescriptor]? {
        guard let vault, !vault.hasLoadError else { return nil }
        return vault.accounts.map { account in
            AgentAccountDescriptor(
                id: account.id,
                issuer: account.issuer,
                label: account.label,
                displayName: account.displayTitle,
                isTOTP: account.type == .totp,
                isSupported: account.isSupportedAlgorithm,
                digits: account.digits,
                period: account.period
            )
        }
    }

    private func generateCode(accountID: UUID, counter: UInt64) throws -> String {
        guard let account = vault?.accounts.first(where: { $0.id == accountID }),
              account.type == .totp, account.isSupportedAlgorithm else {
            throw AgentAccessError.accountUnavailable
        }
        return OTPGenerator.generateHOTP(
            secret: account.secret,
            counter: counter,
            digits: account.digits,
            algorithm: account.algorithm
        )
    }

    private func didServe(_ event: AgentServeEvent) {
        rememberUsedWindow(accountID: event.account.id, counter: event.counter, period: event.account.period)
        let caller = Self.callerName(event.peer)
        lastServe = AgentServeRecord(accountName: event.account.name, caller: caller, date: Date())
        guard settings.showHUDOnServe,
              let account = vault?.accounts.first(where: { $0.id == event.account.id }) else { return }
        CopyHUDController.shared.showAgentServe(account: account, caller: caller, waitedSeconds: event.waitedSeconds)
    }

    /// The first process up the caller's chain that is not the bridge or a shell.
    static func callerName(_ peer: AgentPeerInfo) -> String {
        let skipped: Set<String> = ["glassotp-mcp", "zsh", "bash", "sh", "fish", "dash", "env", "login", "sudo"]
        let names = ([peer.path] + peer.ancestors.map(\.path))
            .compactMap { $0 }
            .map { ($0 as NSString).lastPathComponent }
        return names.first { !skipped.contains($0) } ?? names.first ?? "unknown process"
    }
}

enum AgentAccessError: LocalizedError {
    case accountUnavailable

    var errorDescription: String? {
        "The account is no longer available in the vault."
    }
}

/// Bridges the agent service (off the main actor) to the vault (on it).
private struct MacAgentVaultBackend: AgentVaultBackend {
    let settings: @MainActor @Sendable () -> AgentAccessSettings
    let accounts: @MainActor @Sendable () -> [AgentAccountDescriptor]?
    let generate: @MainActor @Sendable (UUID, UInt64) throws -> String
    let didServe: @MainActor @Sendable (AgentServeEvent) -> Void

    func agentSettings() async -> AgentAccessSettings {
        await settings()
    }

    func agentAccounts() async -> [AgentAccountDescriptor]? {
        await accounts()
    }

    func generateCode(accountID: UUID, counter: UInt64) async throws -> String {
        try await generate(accountID, counter)
    }

    func agentDidServe(_ event: AgentServeEvent) async {
        await didServe(event)
    }
}
