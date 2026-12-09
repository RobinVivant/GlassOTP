import Darwin
import Foundation

/// Writes each served code to a new private file so callers can pass it to a
/// command (`"$(cat <path>)"`) without the code entering a transcript. Files
/// are 0600 in a 0700 directory, created with O_EXCL|O_NOFOLLOW under a random
/// name, and deleted shortly after the code expires.
public final class AgentCodeFileWriter: @unchecked Sendable {
    public static let filePrefix = "otp-"
    public static let fileSuffix = ".txt"

    public let directory: String
    private let graceAfterExpiry: TimeInterval
    private let maxFileAge: TimeInterval
    private let now: @Sendable () -> Date

    public init(
        directory: String = AgentPaths.defaultCodeDirectory(),
        graceAfterExpiry: TimeInterval = 60,
        maxFileAge: TimeInterval = 300,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.directory = directory
        self.graceAfterExpiry = graceAfterExpiry
        self.maxFileAge = maxFileAge
        self.now = now
    }

    public func write(code: String, expiresAt: Date) throws -> String {
        try AgentPaths.ensurePrivateDirectory(directory)
        sweepExpired()

        var randomBytes = [UInt8](repeating: 0, count: 16)
        arc4random_buf(&randomBytes, randomBytes.count)
        let name = Self.filePrefix + randomBytes.map { String(format: "%02x", $0) }.joined() + Self.fileSuffix
        let path = (directory as NSString).appendingPathComponent(name)

        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw AgentPathError.posix("open \(path)", errno) }
        var closed = false
        defer { if !closed { close(fd) } }
        guard fchmod(fd, 0o600) == 0 else {
            let code = errno
            unlink(path)
            throw AgentPathError.posix("fchmod \(path)", code)
        }
        do {
            try AgentSocketIO.writeAll(fd: fd, data: Data(code.utf8))
        } catch {
            unlink(path)
            throw error
        }
        close(fd)
        closed = true

        let delay = max(0, expiresAt.timeIntervalSince(now())) + graceAfterExpiry
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + delay) {
            unlink(path)
        }
        return path
    }

    /// Deletes leftover code files older than `maxFileAge` (for example after
    /// the app quit before its scheduled deletion ran).
    public func sweepExpired() {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: directory) else { return }
        let cutoff = now().addingTimeInterval(-maxFileAge).timeIntervalSince1970
        for name in names where name.hasPrefix(Self.filePrefix) && name.hasSuffix(Self.fileSuffix) {
            let path = (directory as NSString).appendingPathComponent(name)
            var info = stat()
            guard lstat(path, &info) == 0,
                  (info.st_mode & S_IFMT) == S_IFREG,
                  info.st_uid == geteuid() else { continue }
            let modified = TimeInterval(info.st_mtimespec.tv_sec) + TimeInterval(info.st_mtimespec.tv_nsec) / 1e9
            if modified < cutoff {
                unlink(path)
            }
        }
    }
}
