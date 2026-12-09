import Foundation

/// What the app provides to the agent service. Secrets never cross this
/// boundary: the backend returns labels and finished codes only.
public protocol AgentVaultBackend: Sendable {
    func agentSettings() async -> AgentAccessSettings
    /// All vault accounts as descriptors, or nil when the vault is not loaded.
    func agentAccounts() async -> [AgentAccountDescriptor]?
    /// The TOTP code of `accountID` for time step `counter`.
    func generateCode(accountID: UUID, counter: UInt64) async throws -> String
    func agentDidServe(_ event: AgentServeEvent) async
}

/// Errors a backend throws from `generateCode`.
public enum AgentBackendError: Error, Equatable, Sendable {
    /// Agent access, or this account's opt-in, was turned off. The backend
    /// checks this in the same step as generating the code.
    case accessRevoked
}

public struct AgentServeEvent: Equatable, Sendable {
    public var account: AgentAccountSummary
    /// The TOTP time step served, so the app can remember it across launches.
    public var counter: UInt64
    public var delivery: AgentDelivery
    public var waitedSeconds: Double
    public var expiresAt: Date
    public var peer: AgentPeerInfo
}

/// Applies every rule of the agent service to one request: master switch,
/// per-account opt-in, TOTP only, one code per account per window, file
/// delivery by default, and an audit record for every outcome.
public final class AgentRequestProcessor: Sendable {
    private let backend: any AgentVaultBackend
    private let scheduler: AgentCodeScheduler
    private let codeWriter: AgentCodeFileWriter
    private let auditLog: AgentAuditLog?
    private let now: @Sendable () -> Date
    private let sleep: @Sendable (TimeInterval) async throws -> Void

    public init(
        backend: any AgentVaultBackend,
        scheduler: AgentCodeScheduler,
        codeWriter: AgentCodeFileWriter = AgentCodeFileWriter(),
        auditLog: AgentAuditLog? = AgentAuditLog(),
        now: @escaping @Sendable () -> Date = { Date() },
        sleep: @escaping @Sendable (TimeInterval) async throws -> Void = { seconds in
            try await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
        }
    ) {
        self.backend = backend
        self.scheduler = scheduler
        self.codeWriter = codeWriter
        self.auditLog = auditLog
        self.now = now
        self.sleep = sleep
    }

    public func handle(_ request: AgentRequest, peer: AgentPeerInfo) async -> AgentResponse {
        switch request.op {
        case .list:
            return await handleList(request, peer: peer)
        case .code:
            return await handleCode(request, peer: peer)
        }
    }

    private func handleList(_ request: AgentRequest, peer: AgentPeerInfo) async -> AgentResponse {
        let settings = await backend.agentSettings()
        guard settings.isEnabled else {
            return refuse(request, peer: peer, .agentAccessDisabled, Self.disabledMessage)
        }
        guard let accounts = await backend.agentAccounts() else {
            return refuse(request, peer: peer, .unavailable, "GlassOTP could not load its vault. Open the app and check for errors.")
        }
        let servable = AgentAccountMatcher.servableAccounts(accounts, settings: settings)
        audit(request, peer: peer, result: "listed", reason: "\(servable.count) account(s)")
        return AgentResponse(ok: true, accounts: servable.map(\.summary))
    }

    private func handleCode(_ request: AgentRequest, peer: AgentPeerInfo) async -> AgentResponse {
        let settings = await backend.agentSettings()
        guard settings.isEnabled else {
            return refuse(request, peer: peer, .agentAccessDisabled, Self.disabledMessage)
        }
        guard let accounts = await backend.agentAccounts() else {
            return refuse(request, peer: peer, .unavailable, "GlassOTP could not load its vault. Open the app and check for errors.")
        }
        let servable = AgentAccountMatcher.servableAccounts(accounts, settings: settings)

        let account: AgentAccountDescriptor
        switch AgentAccountMatcher.resolve(query: request.account, in: servable) {
        case .found(let match):
            account = match
        case .notFound(let available):
            let message: String
            if available.isEmpty {
                message = "No account is enabled for agent access. The user enables accounts in GlassOTP: Settings -> Agent Access."
            } else {
                let query = request.account ?? ""
                message = "No agent-enabled account matches \"\(query)\". Enabled: \(available.joined(separator: ", "))."
            }
            return refuse(request, peer: peer, .accountNotFound, message)
        case .ambiguous(let candidates):
            return refuse(
                request,
                peer: peer,
                .accountAmbiguous,
                "Several agent-enabled accounts match; name one of: \(candidates.joined(separator: ", "))."
            )
        }

        let delivery = request.delivery ?? .file
        // A window never has more than `period` seconds left, so asking for
        // more would make every window too short.
        let minValidity = Self.clamp(
            request.minValiditySeconds,
            default: AgentProtocol.defaultMinValiditySeconds,
            max: max(0, min(AgentProtocol.maxMinValiditySeconds, TimeInterval(account.effectivePeriod) - 1))
        )
        let timeout = Self.clamp(
            request.timeoutSeconds,
            default: AgentProtocol.defaultTimeoutSeconds,
            max: AgentProtocol.maxTimeoutSeconds
        )

        let deadline = now().addingTimeInterval(timeout)
        var reservation: AgentWindowReservation
        var waited: TimeInterval = 0
        while true {
            switch await scheduler.reserve(
                accountID: account.id,
                period: account.effectivePeriod,
                minValidity: minValidity,
                maxWait: max(0, deadline.timeIntervalSince(now()))
            ) {
            case .success(let reserved):
                reservation = reserved
            case .failure(.rateLimited(let retryAfter)):
                let rounded = (retryAfter * 10).rounded(.up) / 10
                return refuse(
                    request,
                    peer: peer,
                    .rateLimited,
                    "One code per account per \(account.effectivePeriod) s window. The next free window for \(account.displayName) opens in \(Int(rounded.rounded(.up))) s, after this request's \(Int(timeout)) s timeout. Retry with a longer timeout_seconds or later.",
                    account: account,
                    retryAfter: rounded
                )
            }

            if reservation.wait > 0 {
                do {
                    try await sleep(reservation.wait + 0.05)
                } catch {
                    return refuse(request, peer: peer, .agentAccessDisabled, "Agent access was turned off while this request waited.", account: account)
                }
                waited += reservation.wait
            }
            // A wait can overrun (the Mac slept). Never hand out a code that
            // has expired or no longer has the requested validity; take a
            // later window instead (this one stays used).
            let left = reservation.windowEnd.timeIntervalSince(now())
            if left > 0.5, left >= minValidity - 1 { break }
        }

        let latest = await backend.agentSettings()
        guard !Task.isCancelled, latest.isEnabled, latest.enabledAccountIDs.contains(account.id) else {
            return refuse(request, peer: peer, .agentAccessDisabled, "Agent access for \(account.displayName) was turned off while this request waited.", account: account)
        }

        let code: String
        do {
            code = try await backend.generateCode(accountID: account.id, counter: reservation.counter)
        } catch AgentBackendError.accessRevoked {
            return refuse(request, peer: peer, .agentAccessDisabled, "Agent access for \(account.displayName) was turned off.", account: account)
        } catch {
            return refuse(request, peer: peer, .unavailable, "GlassOTP could not generate the code: \(error.localizedDescription)", account: account)
        }
        guard !Task.isCancelled else {
            return refuse(request, peer: peer, .agentAccessDisabled, "Agent access was turned off.", account: account)
        }

        var path: String?
        if delivery == .file {
            do {
                path = try codeWriter.write(code: code, expiresAt: reservation.windowEnd)
            } catch {
                return refuse(request, peer: peer, .internalError, "Could not write the code file: \(error.localizedDescription)", account: account)
            }
        }

        // Every served code is logged; if the log cannot be written, the
        // code is withheld and its file removed.
        guard audit(
            request,
            peer: peer,
            result: "served",
            account: account,
            delivery: delivery,
            windowStart: reservation.windowStart,
            waited: waited
        ) else {
            if let path { try? FileManager.default.removeItem(atPath: path) }
            return .failure(.internalError, "GlassOTP could not write its agent access log (\(auditLog?.path ?? "unknown")), so it withheld the code.")
        }
        await backend.agentDidServe(AgentServeEvent(
            account: account.summary,
            counter: reservation.counter,
            delivery: delivery,
            waitedSeconds: waited,
            expiresAt: reservation.windowEnd,
            peer: peer
        ))

        return AgentResponse(
            ok: true,
            account: account.summary,
            delivery: delivery,
            path: path,
            code: delivery == .inline ? code : nil,
            validFrom: reservation.windowStart,
            expiresAt: reservation.windowEnd,
            waitedSeconds: (waited * 10).rounded() / 10
        )
    }

    static let disabledMessage = "Agent access is turned off in GlassOTP. The user turns it on in the GlassOTP menu bar app (Settings -> Agent Access)."

    static func clamp(_ value: Double?, default defaultValue: TimeInterval, max upperBound: TimeInterval) -> TimeInterval {
        guard let value, value.isFinite else { return defaultValue }
        return Swift.min(upperBound, Swift.max(0, value))
    }

    private func refuse(
        _ request: AgentRequest,
        peer: AgentPeerInfo,
        _ error: AgentErrorCode,
        _ message: String,
        account: AgentAccountDescriptor? = nil,
        retryAfter: Double? = nil
    ) -> AgentResponse {
        audit(request, peer: peer, result: "refused", reason: error.rawValue, account: account)
        return .failure(error, message, retryAfterSeconds: retryAfter)
    }

    @discardableResult
    private func audit(
        _ request: AgentRequest,
        peer: AgentPeerInfo,
        result: String,
        reason: String? = nil,
        account: AgentAccountDescriptor? = nil,
        delivery: AgentDelivery? = nil,
        windowStart: Date? = nil,
        waited: Double? = nil
    ) -> Bool {
        guard let auditLog else { return true }
        return auditLog.append(AgentAuditEntry(
            timestamp: now(),
            operation: request.op.rawValue,
            result: result,
            reason: reason,
            account: account?.displayName,
            accountID: account?.id,
            delivery: delivery,
            windowStart: windowStart,
            waitedSeconds: waited.map { ($0 * 10).rounded() / 10 },
            client: request.client,
            peer: peer
        ))
    }
}
