import Darwin
import Foundation

/// One audit record. It has no field for a code or a secret by design.
public struct AgentAuditEntry: Codable, Equatable, Sendable {
    public var timestamp: Date
    public var operation: String
    public var result: String
    public var reason: String?
    public var account: String?
    public var accountID: UUID?
    public var delivery: AgentDelivery?
    public var windowStart: Date?
    public var waitedSeconds: Double?
    public var client: String?
    public var peer: AgentPeerInfo?

    public init(
        timestamp: Date = Date(),
        operation: String,
        result: String,
        reason: String? = nil,
        account: String? = nil,
        accountID: UUID? = nil,
        delivery: AgentDelivery? = nil,
        windowStart: Date? = nil,
        waitedSeconds: Double? = nil,
        client: String? = nil,
        peer: AgentPeerInfo? = nil
    ) {
        self.timestamp = timestamp
        self.operation = operation
        self.result = result
        self.reason = reason
        self.account = account
        self.accountID = accountID
        self.delivery = delivery
        self.windowStart = windowStart
        self.waitedSeconds = waitedSeconds
        self.client = client.map(Self.sanitizeClient)
        self.peer = peer
    }

    static func sanitizeClient(_ value: String) -> String {
        let printable = value.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        return String(String.UnicodeScalarView(printable).prefix(80))
    }
}

/// Append-only JSON-lines log at ~/Library/Logs/GlassOTP/agent-access.log
/// (0600, directory 0700), rotated to `.1` past `maxBytes`.
public final class AgentAuditLog: @unchecked Sendable {
    public let path: String
    private let maxBytes: Int
    private let lock = NSLock()

    public init(path: String = AgentPaths.defaultAuditLogPath(), maxBytes: Int = 1_048_576) {
        self.path = path
        self.maxBytes = maxBytes
    }

    /// Appends one entry. Returns false when it could not be written; the
    /// request processor then refuses to serve a code.
    @discardableResult
    public func append(_ entry: AgentAuditEntry) -> Bool {
        guard let line = try? AgentSocketIO.encodeLine(entry) else { return false }
        lock.lock()
        defer { lock.unlock() }

        let directory = (path as NSString).deletingLastPathComponent
        guard (try? AgentPaths.ensurePrivateDirectory(directory)) != nil else { return false }

        var info = stat()
        if lstat(path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid() else { return false }
            if Int(info.st_size) + line.count > maxBytes {
                rename(path, path + ".1")
            }
        }

        let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        _ = fchmod(fd, 0o600)
        return (try? AgentSocketIO.writeAll(fd: fd, data: line)) != nil
    }
}
