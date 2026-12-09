import Foundation

/// A vault account as the agent service sees it: labels and OTP parameters,
/// never the secret.
public struct AgentAccountDescriptor: Equatable, Sendable {
    public var id: UUID
    public var issuer: String
    public var label: String
    public var displayName: String
    public var isTOTP: Bool
    public var isSupported: Bool
    public var digits: Int
    public var period: Int

    public init(
        id: UUID,
        issuer: String,
        label: String,
        displayName: String,
        isTOTP: Bool,
        isSupported: Bool,
        digits: Int,
        period: Int
    ) {
        self.id = id
        self.issuer = issuer
        self.label = label
        self.displayName = displayName
        self.isTOTP = isTOTP
        self.isSupported = isSupported
        self.digits = digits
        self.period = period
    }

    public var effectivePeriod: Int { period > 0 ? period : 30 }

    public var isServable: Bool { isTOTP && isSupported }

    public var summary: AgentAccountSummary {
        AgentAccountSummary(
            id: id,
            name: displayName,
            issuer: issuer,
            label: label,
            digits: digits,
            period: effectivePeriod
        )
    }
}

public enum AgentAccountResolution: Equatable, Sendable {
    case found(AgentAccountDescriptor)
    case notFound(available: [String])
    case ambiguous(candidates: [String])
}

public enum AgentAccountMatcher {
    /// Accounts an agent may see: opted in by the user, TOTP, supported algorithm.
    public static func servableAccounts(
        _ accounts: [AgentAccountDescriptor],
        settings: AgentAccessSettings
    ) -> [AgentAccountDescriptor] {
        guard settings.isEnabled else { return [] }
        return accounts.filter { settings.enabledAccountIDs.contains($0.id) && $0.isServable }
    }

    /// Resolves a caller's account query against the opted-in accounts only.
    /// Accounts that exist but were not opted in are reported as not found, so
    /// the service never reveals them.
    public static func resolve(query rawQuery: String?, in servable: [AgentAccountDescriptor]) -> AgentAccountResolution {
        let names = servable.map(\.displayName)
        let query = (rawQuery ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        if query.isEmpty {
            if servable.count == 1 {
                return .found(servable[0])
            }
            return servable.isEmpty ? .notFound(available: []) : .ambiguous(candidates: names)
        }

        if let uuid = UUID(uuidString: query) {
            if let match = servable.first(where: { $0.id == uuid }) {
                return .found(match)
            }
            return .notFound(available: names)
        }

        let needle = normalize(query)
        let exact = servable.filter { candidateKeys(for: $0).contains(needle) }
        if exact.count == 1 {
            return .found(exact[0])
        }
        if exact.count > 1 {
            return .ambiguous(candidates: exact.map(\.displayName))
        }

        let partial = servable.filter { account in
            candidateKeys(for: account).contains { $0.contains(needle) }
        }
        if partial.count == 1 {
            return .found(partial[0])
        }
        if partial.count > 1 {
            return .ambiguous(candidates: partial.map(\.displayName))
        }
        return .notFound(available: names)
    }

    static func candidateKeys(for account: AgentAccountDescriptor) -> [String] {
        let issuer = normalize(account.issuer)
        let label = normalize(account.label)
        var keys = [normalize(account.displayName), issuer, label]
        if !issuer.isEmpty, !label.isEmpty {
            keys.append("\(issuer):\(label)")
            keys.append("\(issuer) (\(label))")
            keys.append("\(issuer) \(label)")
        }
        return keys.filter { !$0.isEmpty }
    }

    static func normalize(_ value: String) -> String {
        value
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    }
}
