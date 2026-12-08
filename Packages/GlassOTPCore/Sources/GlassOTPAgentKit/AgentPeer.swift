import Darwin
import Foundation

/// One process in the caller's ancestry, as the kernel reports it.
public struct AgentProcessInfo: Codable, Equatable, Sendable {
    public var pid: Int32
    public var path: String?

    public init(pid: Int32, path: String?) {
        self.pid = pid
        self.path = path
    }
}

/// Credentials of the process on the other end of a Unix domain socket,
/// taken from the kernel (`getpeereid`, `LOCAL_PEERPID`), not from the request.
public struct AgentPeerInfo: Codable, Equatable, Sendable {
    public var uid: UInt32
    public var gid: UInt32
    public var pid: Int32?
    public var path: String?
    /// Parent, grandparent, ... (up to three levels), for the audit log.
    public var ancestors: [AgentProcessInfo]

    public init(uid: UInt32, gid: UInt32, pid: Int32?, path: String?, ancestors: [AgentProcessInfo] = []) {
        self.uid = uid
        self.gid = gid
        self.pid = pid
        self.path = path
        self.ancestors = ancestors
    }
}

public enum AgentPeerCredentials {
    /// Reads the peer's effective uid/gid. Returns nil when the kernel does not
    /// report them, which callers must treat as a refusal.
    public static func peerIDs(fd: Int32) -> (uid: uid_t, gid: gid_t)? {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0 else { return nil }
        return (uid, gid)
    }

    public static func peerPID(fd: Int32) -> pid_t? {
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0, pid > 0 else {
            return nil
        }
        return pid
    }

    public static func executablePath(pid: pid_t) -> String? {
        let capacity = 4 * Int(MAXPATHLEN)
        var buffer = [CChar](repeating: 0, count: capacity)
        let length = proc_pidpath(pid, &buffer, UInt32(capacity))
        guard length > 0 else { return nil }
        return String(nulTerminated: buffer)
    }

    public static func parentPID(of pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let result = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard result == size else { return nil }
        let parent = pid_t(info.pbi_ppid)
        return parent > 0 ? parent : nil
    }

    public static func describePeer(fd: Int32, ancestorDepth: Int = 3) -> AgentPeerInfo? {
        guard let ids = peerIDs(fd: fd) else { return nil }
        let pid = peerPID(fd: fd)
        var ancestors: [AgentProcessInfo] = []
        if let pid {
            var current = pid
            for _ in 0..<ancestorDepth {
                guard let parent = parentPID(of: current), parent != current else { break }
                ancestors.append(AgentProcessInfo(pid: parent, path: executablePath(pid: parent)))
                if parent == 1 { break }
                current = parent
            }
        }
        return AgentPeerInfo(
            uid: ids.uid,
            gid: ids.gid,
            pid: pid,
            path: pid.flatMap(executablePath(pid:)),
            ancestors: ancestors
        )
    }
}
