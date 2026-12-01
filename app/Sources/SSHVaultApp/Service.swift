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

    /// Restarts the agent (e.g. after an update the old process keeps running).
    static func restart() throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["kickstart", "-k", "gui/\(getuid())/\(label)"]
        try p.run()
        p.waitUntilExit()
        if p.terminationStatus != 0 {
            throw CLIError(message: String(localized: "The agent could not be restarted (launchctl \(p.terminationStatus))."))
        }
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
