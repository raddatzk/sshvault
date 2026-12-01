import CryptoKit
import Foundation

public enum SEError: Error, CustomStringConvertible {
    case invalidInput(String)
    case security(String, CFError?)
    case io(String)

    public var description: String {
        switch self {
        case .invalidInput(let message): return message
        case .io(let message): return message
        case .security(let call, let error):
            if let error { return "\(call): \(error.localizedDescription)" }
            return "\(call) failed"
        }
    }
}

public enum Files {
    /// Writes atomically with permissions 0600. For key blobs and plaintext in the spike.
    public static func writePrivate(_ data: Data, to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString)")
        guard FileManager.default.createFile(
            atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600])
        else { throw SEError.io("cannot write \(tmp.path)") }
        if rename(tmp.path, url.path) != 0 {
            try? FileManager.default.removeItem(at: tmp)
            throw SEError.io("cannot replace \(url.path): \(String(cString: strerror(errno)))")
        }
    }
}

public func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

/// System boot time (seconds since 1970). Changes with every reboot;
/// the self-test uses it to show that “unwrapping works after a reboot”.
public func systemBootTime() -> Int {
    var tv = timeval()
    var size = MemoryLayout<timeval>.size
    var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
    guard sysctl(&mib, 2, &tv, &size, nil, 0) == 0 else { return 0 }
    return Int(tv.tv_sec)
}
