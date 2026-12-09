import Foundation

/// Wire protocol between the GlassOTP menu bar app and local agent clients
/// (`glassotp-mcp`). One JSON object per line over a Unix domain socket; the
/// app answers a single request per connection and closes it.
public enum AgentProtocol {
    public static let version = 1
    /// Largest request line the app reads before refusing the connection.
    public static let maxRequestBytes = 8 * 1024
    /// Largest response line a client accepts.
    public static let maxResponseBytes = 64 * 1024

    public static let defaultMinValiditySeconds: TimeInterval = 8
    public static let maxMinValiditySeconds: TimeInterval = 25
    public static let defaultTimeoutSeconds: TimeInterval = 45
    public static let maxTimeoutSeconds: TimeInterval = 110

    public static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }

    public static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }
}

public enum AgentOperation: String, Codable, Sendable {
    case list
    case code
}

public enum AgentDelivery: String, Codable, Sendable, CaseIterable {
    /// The app writes the code to a new 0600 file and returns only its path.
    case file
    /// The code itself is returned. Only on explicit request.
    case inline
}

public struct AgentRequest: Codable, Equatable, Sendable {
    public var version: Int
    public var op: AgentOperation
    public var account: String?
    public var delivery: AgentDelivery?
    public var minValiditySeconds: Double?
    public var timeoutSeconds: Double?
    /// Self-reported client name (for the audit log only; never trusted).
    public var client: String?

    public init(
        op: AgentOperation,
        account: String? = nil,
        delivery: AgentDelivery? = nil,
        minValiditySeconds: Double? = nil,
        timeoutSeconds: Double? = nil,
        client: String? = nil
    ) {
        self.version = AgentProtocol.version
        self.op = op
        self.account = account
        self.delivery = delivery
        self.minValiditySeconds = minValiditySeconds
        self.timeoutSeconds = timeoutSeconds
        self.client = client
    }
}

public enum AgentErrorCode: String, Codable, Sendable {
    case forbidden
    case badRequest = "bad_request"
    case agentAccessDisabled = "agent_access_disabled"
    case accountNotFound = "account_not_found"
    case accountAmbiguous = "account_ambiguous"
    case unsupportedAccount = "unsupported_account"
    case rateLimited = "rate_limited"
    case unavailable
    case busy
    case internalError = "internal"
}

public struct AgentAccountSummary: Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var issuer: String
    public var label: String
    public var digits: Int
    public var period: Int

    public init(id: UUID, name: String, issuer: String, label: String, digits: Int, period: Int) {
        self.id = id
        self.name = name
        self.issuer = issuer
        self.label = label
        self.digits = digits
        self.period = period
    }
}

public struct AgentResponse: Codable, Equatable, Sendable {
    public var ok: Bool
    public var error: AgentErrorCode?
    public var message: String?
    public var retryAfterSeconds: Double?
    public var accounts: [AgentAccountSummary]?
    public var account: AgentAccountSummary?
    public var delivery: AgentDelivery?
    public var path: String?
    public var code: String?
    public var validFrom: Date?
    public var expiresAt: Date?
    public var waitedSeconds: Double?

    public init(
        ok: Bool,
        error: AgentErrorCode? = nil,
        message: String? = nil,
        retryAfterSeconds: Double? = nil,
        accounts: [AgentAccountSummary]? = nil,
        account: AgentAccountSummary? = nil,
        delivery: AgentDelivery? = nil,
        path: String? = nil,
        code: String? = nil,
        validFrom: Date? = nil,
        expiresAt: Date? = nil,
        waitedSeconds: Double? = nil
    ) {
        self.ok = ok
        self.error = error
        self.message = message
        self.retryAfterSeconds = retryAfterSeconds
        self.accounts = accounts
        self.account = account
        self.delivery = delivery
        self.path = path
        self.code = code
        self.validFrom = validFrom
        self.expiresAt = expiresAt
        self.waitedSeconds = waitedSeconds
    }

    public static func failure(
        _ error: AgentErrorCode,
        _ message: String,
        retryAfterSeconds: Double? = nil
    ) -> AgentResponse {
        AgentResponse(ok: false, error: error, message: message, retryAfterSeconds: retryAfterSeconds)
    }
}

/// What the user allowed in the app. Persisted by the app in its own Keychain
/// access group so other processes running as the same user cannot change it.
public struct AgentAccessSettings: Codable, Equatable, Sendable {
    /// Master switch (the menu bar kill switch). Off by default.
    public var isEnabled: Bool
    /// Accounts the user opted in. Empty by default.
    public var enabledAccountIDs: Set<UUID>
    /// Show a HUD each time an agent receives a code.
    public var showHUDOnServe: Bool

    public init(isEnabled: Bool = false, enabledAccountIDs: Set<UUID> = [], showHUDOnServe: Bool = true) {
        self.isEnabled = isEnabled
        self.enabledAccountIDs = enabledAccountIDs
        self.showHUDOnServe = showHUDOnServe
    }

    enum CodingKeys: String, CodingKey {
        case isEnabled, enabledAccountIDs, showHUDOnServe
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        isEnabled = try container.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? false
        enabledAccountIDs = try container.decodeIfPresent(Set<UUID>.self, forKey: .enabledAccountIDs) ?? []
        showHUDOnServe = try container.decodeIfPresent(Bool.self, forKey: .showHUDOnServe) ?? true
    }
}
