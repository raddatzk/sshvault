import AppKit
import Darwin
import Foundation
import ServiceManagement

// Starting the agent from the app (M6.5): the LaunchAgent in Contents/Library/LaunchAgents is
// registered with SMAppService. launchd then runs Contents/Helpers/sshvault agent at login and
// restarts it if it crashes.

enum AgentService {
    static let label = "me.raddatz.sshvault.agent"
    static let service = SMAppService.agent(plistName: "\(label).plist")

    static var logFile: URL {
        URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Logs/sshvault/agent.log")
    }

    /// ~/.ssh/sshvault.sock → the agent socket: a path without spaces for "IdentityAgent" in
    /// ~/.ssh/config. Created only if nothing is there yet; an existing file is never replaced.
    static func linkSocket() {
        guard ProcessInfo.processInfo.environment["SSHVAULT_HOME"] == nil else { return }
        let home = URL(fileURLWithPath: NSHomeDirectory())
        let link = home.appendingPathComponent(".ssh/sshvault.sock")
        var st = stat()
        guard lstat(link.path, &st) != 0 else { return }
        let target = home.appendingPathComponent("Library/Application Support/sshvault/agent.sock")
        try? FileManager.default.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        try? FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
    }

    private static var target: String { "gui/\(getuid())/\(label)" }

    /// Whether launchd has the agent's job loaded. The login item can be enabled while the job is
    /// not: casks up to v0.1.0-35 booted it out on every upgrade, and it then stayed stopped until
    /// the next login.
    static var isLoaded: Bool { (try? launchctl(["print", target])) == 0 }

    /// Restarts the agent (e.g. after an update the old process keeps running). If launchd has no
    /// job for it although the login item is enabled, registering again loads and starts it.
    static func restart() throws {
        guard isLoaded else {
            try reload()
            return
        }
        let status = try launchctl(["kickstart", "-k", target])
        if status != 0 {
            throw CLIError(message: String(localized: "The agent could not be restarted (launchctl \(status))."))
        }
    }

    /// The login item is enabled but launchd has no job: register again (RunAtLoad starts it).
    /// Does nothing otherwise, so it is safe to call at every app start.
    static func reloadIfMissing() {
        guard service.status == .enabled, !isLoaded else { return }
        try? reload()
    }

    /// After a self-update (Sparkle) the agent still runs the replaced binary, and the new helper
    /// no longer trusts it, so it can neither sign nor answer the control socket. The cask's
    /// postflight restarts it after `brew upgrade`; Sparkle has no such step, so the app restarts
    /// it once on its first launch with a new version. Only in builds that update themselves:
    /// a development build must not restart the installed agent. Returns whether it restarted.
    @MainActor
    static func restartAfterUpdate() -> Bool {
        let key = "lastLaunchedVersion"
        let last = UserDefaults.standard.string(forKey: key)
        UserDefaults.standard.set(bundledVersion, forKey: key)
        guard Updater.shared.isAvailable, let last, last != bundledVersion,
              service.status == .enabled else { return false }
        return (try? restart()) != nil
    }

    private static func reload() throws {
        try? service.unregister()
        try service.register()
    }

    private static func launchctl(_ args: [String]) throws -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        return p.terminationStatus
    }

    /// Executable path of a process, or nil.
    static func executablePath(pid: Int) -> String? {
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let n = proc_pidpath(Int32(pid), &buf, UInt32(buf.count))
        guard n > 0 else { return nil }
        return String(cString: buf)
    }

    /// The version as the Go binary prints it ("v0.2.0", "v0.2.0-3-gabc"), from the app bundle.
    static var bundledVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "SSHVaultVersion") as? String ?? ""
    }
}

extension SMAppService.Status {
    var isOn: Bool { self == .enabled || self == .requiresApproval }
}
