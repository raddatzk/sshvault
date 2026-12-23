import Darwin
import Foundation
import Observation
import ServiceManagement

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
    var aliases: [HostAlias]?

    /// The ssh_config aliases of a host (then ssh selects the key only through them).
    func aliases(of host: String) -> [String] { aliases?.first { $0.host == host }?.aliases ?? [] }
}

struct HostAlias: Codable, Hashable {
    var host: String
    var aliases: [String]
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
    /// nil: an agent from before this list.
    var active: [ActiveApproval]?
}

/// An approval that is remembered right now: this tool signs without asking until it ends.
struct ActiveApproval: Codable, Hashable, Identifiable {
    var allow: Criteria
    var user: String?
    var until: String?      // RFC 3339; nil with untilLock
    var untilLock: Bool?
    var rules: [Criteria]   // the rules that set its duration; empty: the default duration
    var id: String { allow.id + "\u{0}" + (user ?? "") }
}

struct SSHConfigState: Codable, Equatable {
    var file: String
    var exists: Bool
    var included: Bool
}

struct PairingRequestInfo: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var created: String
    var code: String
}

struct VaultStatus: Codable {
    var vault: String
    var vaultExists: Bool
    var bound: Bool
    var device: Device
    var binding: String
    var keys: Int
    var recovery: Bool
    var devices: [Device]
    var pairingRequests: [PairingRequestInfo]
    var sshConfig: SSHConfigState?
    var agent: AgentState?
}

/// What a rule approves: a tool (program and app) for a key and host; nil means any.
struct Criteria: Codable, Hashable, Identifiable {
    var key: String?
    var host: String?
    var app: String?
    var program: String?
    var id: String { [key, host, app, program].map { $0 ?? "" }.joined(separator: "\u{0}") }
}

/// sshvault config --json; durations in seconds.
struct Settings: Codable, Equatable {
    struct Rule: Codable, Equatable, Identifiable {
        var id = UUID()
        var key: String?
        var host: String?
        var app: String?
        var program: String?
        /// nil: the rule does not set a duration (only notify).
        var approveFor: Int?
        /// Instead of approveFor: until the screen locks, once confirmed with Touch ID.
        var untilLock: Bool?
        /// nil: the rule does not change whether a signature notifies.
        var notify: Bool?
        /// Output only: config.mac has a confirmation for this until-lock rule.
        var confirmed: Bool?
        enum CodingKeys: String, CodingKey { case key, host, app, program, approveFor, untilLock, notify, confirmed }

        init(criteria: Criteria) {
            key = criteria.key; host = criteria.host; app = criteria.app; program = criteria.program
        }

        var criteria: Criteria { Criteria(key: key, host: host, app: app, program: program) }

        static let untilLockTag = -1
        static let unsetTag = -2

        /// For the duration picker: seconds, untilLockTag or unsetTag.
        var duration: Int {
            get { untilLock == true ? Self.untilLockTag : approveFor ?? Self.unsetTag }
            set {
                untilLock = newValue == Self.untilLockTag ? true : nil
                approveFor = newValue >= 0 ? newValue : nil
            }
        }

        var needsConfirmation: Bool { untilLock == true && confirmed == false }
    }
    var approveFor: Int
    var notify: Bool
    var notifyUnlock: Bool
    var rules: [Rule]

    /// The rules by host, hosts in alphabetical order and rules for any host last. Only for
    /// display: the order of rules has no meaning (the shorter duration wins).
    var rulesByHost: [(host: String?, rules: [Rule])] {
        Dictionary(grouping: rules, by: \.host)
            .map { (host: $0.key, rules: $0.value) }
            .sorted { a, b in
                guard let x = a.host else { return false }
                guard let y = b.host else { return true }
                return x.localizedStandardCompare(y) == .orderedAscending
            }
    }

    /// Equal apart from the rules' ids, which every load makes anew.
    func sameContent(as other: Settings) -> Bool {
        func plain(_ s: Settings) -> Settings {
            var s = s
            let id = UUID(uuid: UUID_NULL)
            for i in s.rules.indices { s.rules[i].id = id }
            return s
        }
        return plain(self) == plain(other)
    }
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
    var programPath: String?
    var appPath: String?
    /// The rule that approves exactly this tool for this key and host (signatures and refusals).
    var allow: Criteria?
}

struct LogEntry: Identifiable, Hashable {
    let id = UUID()
    let line: LogLine
}

private struct ControlEvent: Codable {
    var type: String
    var state: AgentState?
    var signature: LogLine?
    var allow: Criteria?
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
    var error: String?            // loading failed
    var actionError: String?      // a change failed; shown as an alert
    var busy: String?             // running change, e.g. "Generating key…" (Touch ID may be showing)
    var area: Area? = .keys       // sidebar selection
    var agentAtLogin: SMAppService.Status = .notRegistered
    var appAtLogin: SMAppService.Status = .notRegistered
    var keySheet: KeySheet?       // open sheet of the Keys area (also from the menu commands)
    /// "Customize…" in a signature notification: the main window shows AllowSheet for it.
    var allowRequest: Criteria?
    /// Counts state events: the agent publishes one whenever approvals or the config change.
    var stateEvents = 0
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
        if eventsTask == nil, !AgentService.restartAfterUpdate() { AgentService.reloadIfMissing() }
        refreshServices()
        guard eventsTask == nil else { return }
        Task { await refresh() }
        eventsTask = Task { [weak self] in await self?.followEvents() }
    }

    func refresh() async {
        loading = true
        defer { loading = false }
        do {
            let status: VaultStatus = try await Self.runJSON(["status", "--json"])
            self.status = status
            if status.bound {
                async let keys: [Key] = Self.runJSON(["list", "--json"])
                async let log: [LogLine] = Self.runJSON(["log", "-n", "500", "--json"])
                self.keys = try await keys
                self.log = try await log.reversed().map { LogEntry(line: $0) }
            } else {
                self.keys = []
                self.log = []
            }
            self.error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    // MARK: - Changes (each unlocks the vault: Touch ID)

    /// Runs a changing CLI command, shows its progress and errors, and reloads afterwards.
    @discardableResult
    func change(_ title: String, _ args: [String], stdin: Data? = nil) async -> Data? {
        busy = title
        defer { busy = nil }
        do {
            let out = try await Self.run(args, stdin: stdin)
            await refresh()
            return out
        } catch {
            actionError = error.localizedDescription
            return nil
        }
    }

    func generate(name: String, type: String, hosts: [HostEntry]) async -> String? {
        var args = ["keygen", "--type", type] + Self.hostArgs(hosts)
        args += ["--", name]
        guard let out = await change(String(localized: "Generating \(name)…"), args) else { return nil }
        return String(decoding: out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Imports a key file. passphrase nil: the file is expected to be unencrypted; if it is not,
    /// the result is .needsPassphrase.
    enum ImportResult { case done, needsPassphrase, failed }

    func importKey(path: String, name: String, hosts: [HostEntry], passphrase: String?) async -> ImportResult {
        var args = ["import", "--passphrase-stdin"]
        if !name.isEmpty { args += ["--name", name] }
        args += Self.hostArgs(hosts)
        args += ["--", path]
        busy = String(localized: "Importing…")
        defer { busy = nil }
        do {
            _ = try await Self.run(args, stdin: passphrase.map { Data(($0 + "\n").utf8) } ?? Data())
            await refresh()
            return .done
        } catch let e as CLIError where passphrase == nil && e.message.contains("no passphrase on stdin") {
            return .needsPassphrase
        } catch {
            actionError = error.localizedDescription
            return .failed
        }
    }

    func export(name: String, to path: String, passphrase: String) async -> Bool {
        await change(String(localized: "Exporting \(name)…"), ["export", "--out", path, "--passphrase-stdin", "--", name],
                     stdin: Data((passphrase + "\n").utf8)) != nil
    }

    /// First Mac: device key and a new vault.
    func createVault() async {
        await change(String(localized: "Creating the vault…"), ["init"])
    }

    func removeDevice(_ d: Device) async {
        await change(String(localized: "Removing \(d.name)…"), ["device", "rm", "--", d.id])
    }

    /// Copies the verified public key (sshvault pubkey: unlocks the vault). The list is read
    /// without unlocking and must not end up in authorized_keys (review after M6).
    func copyVerifiedPublicKey(_ key: Key) async {
        guard let out = await change(String(localized: "Reading the verified public key…"), ["pubkey", "--", key.name]) else { return }
        copy(String(decoding: out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Empties sign.log down to the line that records the clearing (no Touch ID).
    func clearLog() async {
        await change(String(localized: "Clearing the activity log…"), ["log", "--clear"])
    }

    func remove(name: String) async {
        await change(String(localized: "Removing \(name)…"), ["rm", "--", name])
    }

    func rename(name: String, to newName: String) async -> Bool {
        await change(String(localized: "Renaming \(name)…"), ["rename", "--", name, newName]) != nil
    }

    func setHosts(name: String, hosts: [HostEntry]) async -> Bool {
        // --hosts replaces the list, --no-alias drops the old aliases, --alias sets the new ones.
        var args = ["hosts", "--hosts", hosts.hostNames.joined(separator: ","), "--no-alias"]
        if !hosts.aliasPairs.isEmpty { args += ["--alias", hosts.aliasPairs.joined(separator: ",")] }
        args += ["--", name]
        return await change(String(localized: "Saving hosts of \(name)…"), args) != nil
    }

    func loadSettings() async -> Settings? {
        do { return try await Self.runJSON(["config", "--json"]) }
        catch { actionError = error.localizedDescription; return nil }
    }

    /// --hosts and --alias for keygen and import.
    nonisolated static func hostArgs(_ hosts: [HostEntry]) -> [String] {
        var args: [String] = []
        if !hosts.hostNames.isEmpty { args += ["--hosts", hosts.hostNames.joined(separator: ",")] }
        if !hosts.aliasPairs.isEmpty { args += ["--alias", hosts.aliasPairs.joined(separator: ",")] }
        return args
    }

    func saveSettings(_ settings: Settings) async -> Bool {
        let enc = JSONEncoder()
        enc.keyEncodingStrategy = .convertToSnakeCase
        guard let data = try? enc.encode(settings) else { return false }
        return await change(String(localized: "Saving settings…"), ["config", "--set-json"], stdin: data) != nil
    }

    /// Changes the settings on top of what the config file holds now, so that a rule added
    /// meanwhile (from a notification, by the CLI) is not lost.
    func updateSettings(_ edit: (inout Settings) -> Void) async -> Bool {
        guard var s = await loadSettings() else { return false }
        edit(&s)
        return await saveSettings(s)
    }

    /// Approves a tool: replaces the rule with the same criteria and puts it first. Saving an
    /// until-lock rule asks for Touch ID (in the CLI).
    func allow(_ criteria: Criteria, duration: Int, notify: Bool?) async -> Bool {
        guard var s = await loadSettings() else { return false }
        s.rules.removeAll { $0.criteria == criteria }
        var rule = Settings.Rule(criteria: criteria)
        rule.duration = duration
        rule.notify = notify
        s.rules.insert(rule, at: 0)
        return await saveSettings(s)
    }

    func removeApproval(_ criteria: Criteria) async -> Bool {
        guard var s = await loadSettings() else { return false }
        s.rules.removeAll { $0.criteria == criteria }
        return await saveSettings(s)
    }

    /// Confirms all until-lock rules with Touch ID (after editing the file by hand or a rotation).
    func confirmUntilLock() async -> Bool {
        await change(String(localized: "Confirming rules…"), ["config", "--confirm"]) != nil
    }

    // MARK: - Agent and app at login (SMAppService)

    func refreshServices() {
        agentAtLogin = AgentService.service.status
        appAtLogin = SMAppService.mainApp.status
    }

    /// The agent's switch: registering starts it now and at every login, unregistering stops it.
    func setAgentAtLogin(_ on: Bool) {
        do {
            if on {
                try AgentService.service.register()
                AgentService.linkSocket()
                agent = .connecting // until followEvents reaches it
            } else {
                try AgentService.service.unregister()
            }
        } catch {
            actionError = error.localizedDescription
        }
        refreshServices()
        if agentAtLogin == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
    }

    func setAppAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            actionError = error.localizedDescription
        }
        refreshServices()
    }

    func restartAgent() {
        do { try AgentService.restart() } catch { actionError = error.localizedDescription }
        refreshServices()
    }

    /// A running agent that this app did not start (scripts/install.sh, brew services): its
    /// executable path, so the user can stop it. nil if none or if it is ours.
    var foreignAgentPath: String? {
        guard let st = agent.state, let path = AgentService.executablePath(pid: st.pid) else { return nil }
        let ours = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/sshvault").resolvingSymlinksInPath().path
        return URL(fileURLWithPath: path).resolvingSymlinksInPath().path == ours ? nil : path
    }

    /// The running agent is from another version than this app (after an update): restart it.
    var agentOutdated: Bool {
        guard let st = agent.state, foreignAgentPath == nil else { return false }
        return st.version != AgentService.bundledVersion
    }

    /// Shows a notice the way signatures are shown (and asks macOS for permission the first time).
    func testNotification() async {
        do { _ = try await Self.run(["test-notification"]) } catch { actionError = error.localizedDescription }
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
                for await line in lines {
                    guard let ev = try? decoder.decode(ControlEvent.self, from: Data(line.utf8)) else { continue }
                    if let st = ev.state { agent = .running(st); stateEvents += 1 }
                    if let sig = ev.signature { log.insert(LogEntry(line: sig), at: 0) }
                    if let allow = ev.allow { allowRequest = allow }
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

    /// Runs the bundled CLI. stdin: data for the pipe (passphrases, JSON); never argv or the
    /// environment. Without stdin the CLI reads from /dev/null.
    nonisolated static func run(_ args: [String], stdin: Data? = nil) async throws -> Data {
        try await Task.detached { try runSync(args, stdin: stdin) }.value
    }

    nonisolated private static func runSync(_ args: [String], stdin: Data?) throws -> Data {
        let p = Process()
        p.executableURL = cli
        p.arguments = args
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        let inPipe = stdin.map { _ in Pipe() }
        p.standardInput = inPipe ?? FileHandle.nullDevice
        try p.run()
        if let inPipe, let stdin {
            try? inPipe.fileHandleForWriting.write(contentsOf: stdin)
            try? inPipe.fileHandleForWriting.close()
        }
        // Read stderr concurrently so that neither pipe can fill up and block the CLI.
        var errData = Data()
        let errDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            errData = err.fileHandleForReading.readDataToEndOfFile()
            errDone.signal()
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        errDone.wait()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            let msg = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw CLIError(message: msg.isEmpty ? "sshvault \(args.first ?? "") failed (\(p.terminationStatus))" : msg)
        }
        return data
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
    static func events(path: String) throws -> AsyncDropFirstSequence<AsyncStream<String>> {
        let h = try connect(path: path)
        h.write(Data("{\"cmd\":\"events\"}\n".utf8))
        return Lines.of(h).dropFirst()
    }
}
