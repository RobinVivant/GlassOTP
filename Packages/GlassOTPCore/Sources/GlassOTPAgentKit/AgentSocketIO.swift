import Darwin
import Foundation

public enum AgentSocketIOError: Error, Equatable, Sendable {
    case timedOut
    case tooLarge
    case closedBeforeLine
    case posix(String, Int32)
}

enum AgentSocketIO {
    static func makeAddress(path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        let bytes = Array(path.utf8)
        guard bytes.count < capacity else {
            throw AgentPathError.pathTooLong(path)
        }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            raw.copyBytes(from: bytes)
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return address
    }

    static func setCloseOnExec(_ fd: Int32) {
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    }

    static func setBlocking(_ fd: Int32, _ blocking: Bool) {
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0 else { return }
        _ = fcntl(fd, F_SETFL, blocking ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK))
    }

    static func setNoSigPipe(_ fd: Int32) {
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    private static func timeval(_ seconds: TimeInterval) -> Darwin.timeval {
        let clamped = max(0.001, seconds)
        let whole = floor(clamped)
        return Darwin.timeval(tv_sec: Int(whole), tv_usec: Int32((clamped - whole) * 1_000_000))
    }

    static func setTimeouts(_ fd: Int32, receive: TimeInterval, send: TimeInterval) {
        setReceiveTimeout(fd, receive)
        var sendValue = timeval(send)
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendValue, socklen_t(MemoryLayout<Darwin.timeval>.size))
    }

    static func setReceiveTimeout(_ fd: Int32, _ seconds: TimeInterval) {
        var value = timeval(seconds)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &value, socklen_t(MemoryLayout<Darwin.timeval>.size))
    }

    /// Reads bytes up to the first newline. The newline is not returned.
    /// With a `deadline`, the whole line must arrive before it, so a peer
    /// that trickles bytes cannot hold the connection open.
    static func readLine(fd: Int32, maxBytes: Int, deadline: Date? = nil) throws -> Data {
        var collected = Data()
        var chunk = [UInt8](repeating: 0, count: 1024)
        while true {
            if let deadline {
                let remaining = deadline.timeIntervalSinceNow
                guard remaining > 0 else { throw AgentSocketIOError.timedOut }
                setReceiveTimeout(fd, remaining)
            }
            let count = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if count < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK { throw AgentSocketIOError.timedOut }
                throw AgentSocketIOError.posix("read", errno)
            }
            if count == 0 {
                if collected.isEmpty { throw AgentSocketIOError.closedBeforeLine }
                return collected
            }
            if let newline = chunk[0..<count].firstIndex(of: 0x0A) {
                collected.append(contentsOf: chunk[0..<newline])
                guard collected.count <= maxBytes else { throw AgentSocketIOError.tooLarge }
                return collected
            }
            collected.append(contentsOf: chunk[0..<count])
            guard collected.count <= maxBytes else { throw AgentSocketIOError.tooLarge }
        }
    }

    static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let written = write(fd, base.advanced(by: offset), raw.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    if errno == EAGAIN || errno == EWOULDBLOCK { throw AgentSocketIOError.timedOut }
                    throw AgentSocketIOError.posix("write", errno)
                }
                offset += written
            }
        }
    }

    static func encodeLine<T: Encodable>(_ value: T) throws -> Data {
        var data = try AgentProtocol.makeEncoder().encode(value)
        data.append(0x0A)
        return data
    }
}
