import Foundation

/// Lines from a pipe or socket, read with readabilityHandler (a dispatch source per handle).
///
/// Not FileHandle.bytes: Foundation reads every AsyncBytes of the process on one serial queue
/// with a blocking read(). The long-lived events stream of the control socket then holds back
/// a step session's output until the agent sends its next event (pair approve and recovery
/// setup hung on "Working…" while the CLI waited for an answer).
enum Lines {
    static func of(_ handle: FileHandle) -> AsyncStream<String> {
        AsyncStream { continuation in
            let buffer = Buffer()
            handle.readabilityHandler = { h in
                // read(2) instead of availableData: a read error (a socket reset) ends the
                // stream instead of raising an Objective-C exception. read(upToCount:) would
                // wait until the count is full.
                let chunk = readAvailable(h.fileDescriptor)
                guard !chunk.isEmpty else {
                    h.readabilityHandler = nil
                    if let rest = buffer.rest() { continuation.yield(rest) }
                    continuation.finish()
                    return
                }
                for line in buffer.append(chunk) { continuation.yield(line) }
            }
            continuation.onTermination = { _ in handle.readabilityHandler = nil }
        }
    }

    /// What one read(2) returns; empty at the end or on an error.
    private static func readAvailable(_ fd: Int32) -> Data {
        var bytes = [UInt8](repeating: 0, count: 64 * 1024)
        defer { bytes.withUnsafeMutableBytes { _ = memset($0.baseAddress, 0, $0.count) } }
        while true {
            let n = bytes.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n < 0 && errno == EINTR { continue }
            return n > 0 ? Data(bytes[..<n]) : Data()
        }
    }

    /// Bytes after the last newline. Only touched from the handle's handler, which runs serially.
    private final class Buffer: @unchecked Sendable {
        private var data = Data()

        func append(_ chunk: Data) -> [String] {
            data.append(chunk)
            var lines: [String] = []
            while let nl = data.firstIndex(of: UInt8(ascii: "\n")) {
                var line = data[data.startIndex..<nl]
                if line.last == UInt8(ascii: "\r") { line = line.dropLast() }
                lines.append(String(decoding: line, as: UTF8.self))
                data.removeSubrange(data.startIndex...nl)
            }
            return lines
        }

        func rest() -> String? {
            defer { data = Data() }
            return data.isEmpty ? nil : String(decoding: data, as: UTF8.self)
        }
    }
}
