import Darwin
import Foundation
import Observation

// The app's view of sshvault (DESIGN.md, M6 "Architecture"): data from the bundled CLI with
// --json, live state from the agent's control socket. The app never reads vault files itself.

struct Key: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var comment: String
    var type: String
    var fingerprint: String
    var publicKey: String
    var created: String
    var hosts: [String]
    var alias: String?
}

struct Device: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var added: String?
    var this: Bool
}

struct AgentState: Codable, Equatable {
    var version: String
    var pid: Int
    var since: String
    var socket: String
    var vault: String
    var unlocked: Bool
    var safeMode: Bool
    var approvals: Int
}

struct VaultStatus: Codable {
    var vault: String
    var device: Device
    var binding: String
    var keys: Int
    var recovery: Bool
    var devices: [Device]
    var pairingRequests: Int
    var agent: AgentState?
}

struct LogLine: Codable, Hashable {
    var time: String
    var result: String
    var key: String
    var keyFp: String?
    var host: String?
    var hostFp: String?
    var user: String?
    var program: String
    var app: String?
    var chain: String
    var alg: String?
    var error: String?
}

struct LogEntry: Identifiable, Hashable {
    let id = UUID()
    let line: LogLine
}

private struct ControlEvent: Codable {
    var type: String
    var state: AgentState?
    var signature: LogLine?
}

private let decoder: JSONDecoder = {
    let d = JSONDecoder()
    d.keyDecodingStrategy = .convertFromSnakeCase
    return d
}()

enum AgentLink: Equatable {
    case connecting
    case notRunning
    case running(AgentState)
}

@MainActor @Observable
final class AppModel {
    var keys: [Key] = []
    var status: VaultStatus?
    var log: [LogEntry] = [] // newest first
    var agent: AgentLink = .connecting
    var error: String?
    var loading = false

    private var eventsTask: Task<Void, Never>?

    /// The bundled CLI (Contents/Helpers/sshvault).
    nonisolated static var cli: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/sshvault")
    }

    /// $SSHVAULT_HOME/control.sock, as the CLI resolves it.
    nonisolated static var controlSocket: String {
        let home = ProcessInfo.processInfo.environment["SSHVAULT_HOME"].flatMap { $0.isEmpty ? nil : $0 }
            ?? (NSHomeDirectory() as NSString).appendingPathComponent("Library/Application Support/sshvault")
        return (home as NSString).appendingPathComponent("control.sock")
    }

    func start() {
        guard eventsTask == nil else { return }
        Task { await refresh() }
        eventsTask = Task { [weak self] in await self?.followEvents() }
    }

    func refresh() async {
        loading = true
        defer { loading = false }
        do {
            async let keys: [Key] = Self.runJSON(["list", "--json"])
            async let status: VaultStatus = Self.runJSON(["status", "--json"])
            async let log: [LogLine] = Self.runJSON(["log", "-n", "500", "--json"])
            self.keys = try await keys
            self.status = try await status
            self.log = try await log.reversed().map { LogEntry(line: $0) }
            self.error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Drops approvals and the vault key in the agent (like a screen lock).
    func lockNow() {
        Task.detached {
            _ = try? ControlSocket.request(path: Self.controlSocket, cmd: "lock")
        }
    }

    // MARK: - Live state

    private func followEvents() async {
        while !Task.isCancelled {
            do {
                let lines = try ControlSocket.events(path: Self.controlSocket)
                for try await line in lines {
                    guard let ev = try? decoder.decode(ControlEvent.self, from: Data(line.utf8)) else { continue }
                    if let st = ev.state { agent = .running(st) }
                    if let sig = ev.signature { log.insert(LogEntry(line: sig), at: 0) }
                }
            } catch {}
            agent = .notRunning
            try? await Task.sleep(for: .seconds(3))
        }
    }

    // MARK: - CLI

    nonisolated static func runJSON<T: Decodable>(_ args: [String]) async throws -> T {
        let data = try await run(args)
        return try decoder.decode(T.self, from: data)
    }

    nonisolated static func run(_ args: [String]) async throws -> Data {
        try await Task.detached {
            let p = Process()
            p.executableURL = cli
            p.arguments = args
            let out = Pipe(), err = Pipe()
            p.standardOutput = out
            p.standardError = err
            p.standardInput = FileHandle.nullDevice
            try p.run()
            let data = out.fileHandleForReading.readDataToEndOfFile()
            let errData = err.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            guard p.terminationStatus == 0 else {
                let msg = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                throw CLIError(message: msg.isEmpty ? "sshvault \(args.first ?? "") failed (\(p.terminationStatus))" : msg)
            }
            return data
        }.value
    }
}

struct CLIError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

// MARK: - Control socket client

enum ControlSocket {
    struct Failure: LocalizedError {
        let errorDescription: String?
    }

    static func connect(path: String) throws -> FileHandle {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure(errorDescription: "socket: \(errno)") }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            close(fd)
            throw Failure(errorDescription: "socket path too long")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.copyBytes(from: bytes)
            buf[bytes.count] = 0
        }
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard ok == 0 else {
            close(fd)
            throw Failure(errorDescription: "agent not running")
        }
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    /// One request, one answer line.
    static func request(path: String, cmd: String) throws -> Data {
        let h = try connect(path: path)
        h.write(Data("{\"cmd\":\"\(cmd)\"}\n".utf8))
        var answer = Data()
        while let chunk = try h.read(upToCount: 4096), !chunk.isEmpty {
            answer.append(chunk)
            if chunk.contains(UInt8(ascii: "\n")) { break }
        }
        return answer
    }

    /// The events stream as lines; the first line ({"ok":true}) is skipped.
    static func events(path: String) throws -> AsyncDropFirstSequence<AsyncLineSequence<FileHandle.AsyncBytes>> {
        let h = try connect(path: path)
        h.write(Data("{\"cmd\":\"events\"}\n".utf8))
        return h.bytes.lines.dropFirst()
    }
}
