import Darwin
import Foundation

public enum AgentPathError: Error, Equatable, Sendable, LocalizedError {
    case notADirectory(String)
    case wrongOwner(String)
    case unsafeExistingFile(String)
    case pathTooLong(String)
    case posix(String, Int32)

    public var errorDescription: String? {
        switch self {
        case .notADirectory(let path):
            return "\(path) is not a real directory (symlinks are refused)."
        case .wrongOwner(let path):
            return "\(path) is not owned by the current user."
        case .unsafeExistingFile(let path):
            return "\(path) exists and is not a socket owned by the current user."
        case .pathTooLong(let path):
            return "Socket path is too long for a Unix domain socket: \(path)"
        case .posix(let operation, let code):
            return "\(operation) failed: \(String(cString: strerror(code)))"
        }
    }
}

/// Well-known local paths. Nothing here is reachable over the network.
public enum AgentPaths {
    public static let socketEnvironmentOverride = "GLASSOTP_AGENT_SOCKET"

    /// ~/Library/Application Support/GlassOTP/Agent (0700).
    public static func defaultSocketDirectory(home: String = NSHomeDirectory()) -> String {
        (home as NSString).appendingPathComponent("Library/Application Support/GlassOTP/Agent")
    }

    public static func defaultSocketPath(home: String = NSHomeDirectory()) -> String {
        (defaultSocketDirectory(home: home) as NSString).appendingPathComponent("agent.sock")
    }

    /// Socket path for clients: an explicit override (tests) or the default.
    public static func clientSocketPath(environment: [String: String] = ProcessInfo.processInfo.environment) -> String {
        if let override = environment[socketEnvironmentOverride], !override.isEmpty {
            return override
        }
        return defaultSocketPath()
    }

    /// ~/Library/Logs/GlassOTP/agent-access.log
    public static func defaultAuditLogPath(home: String = NSHomeDirectory()) -> String {
        (home as NSString).appendingPathComponent("Library/Logs/GlassOTP/agent-access.log")
    }

    /// Per-user private temp dir (`confstr(_CS_DARWIN_USER_TEMP_DIR)`), shared by
    /// every process of this user and unreadable by other users.
    public static func userTemporaryDirectory() -> String {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        let length = confstr(_CS_DARWIN_USER_TEMP_DIR, &buffer, buffer.count)
        if length > 0, length <= buffer.count {
            return String(nulTerminated: buffer)
        }
        return NSTemporaryDirectory()
    }

    public static func defaultCodeDirectory() -> String {
        (userTemporaryDirectory() as NSString).appendingPathComponent("glassotp-agent")
    }

    /// Creates `path` (and missing parents) and enforces that the final
    /// component is a real directory owned by this user with exactly `mode`.
    public static func ensurePrivateDirectory(_ path: String, mode: mode_t = 0o700) throws {
        let uid = geteuid()
        var info = stat()
        if lstat(path, &info) != 0 {
            guard errno == ENOENT else { throw AgentPathError.posix("lstat \(path)", errno) }
            let parent = (path as NSString).deletingLastPathComponent
            if !parent.isEmpty, parent != path {
                var parentInfo = stat()
                if lstat(parent, &parentInfo) != 0 {
                    try FileManager.default.createDirectory(
                        atPath: parent,
                        withIntermediateDirectories: true,
                        attributes: [.posixPermissions: NSNumber(value: Int16(0o700))]
                    )
                }
            }
            if mkdir(path, mode) != 0, errno != EEXIST {
                throw AgentPathError.posix("mkdir \(path)", errno)
            }
            guard lstat(path, &info) == 0 else { throw AgentPathError.posix("lstat \(path)", errno) }
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            throw AgentPathError.notADirectory(path)
        }
        guard info.st_uid == uid else {
            throw AgentPathError.wrongOwner(path)
        }
        if (info.st_mode & 0o7777) != mode {
            guard chmod(path, mode) == 0 else { throw AgentPathError.posix("chmod \(path)", errno) }
        }
    }
}

extension String {
    /// Decodes a NUL-terminated C buffer as UTF-8.
    init(nulTerminated buffer: [CChar]) {
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        self = String(decoding: bytes, as: UTF8.self)
    }
}
