#if DEBUG
import AppKit
import SwiftUI

/// Looks at the views without the installed app. Only in debug builds, which are never bundled
/// or released (app/build.sh builds release).
@MainActor
enum SelfTest {
    private static func folder(after flag: String) -> URL? {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: flag), args.count > i + 1 else { return nil }
        let url = URL(fileURLWithPath: args[i + 1])
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    /// --selftest-render DIR: the popover in several states and the Settings tabs as PNG files,
    /// with made-up data. Neither the CLI nor the agent is contacted.
    static func renderIfAsked() {
        guard let dir = folder(after: "--selftest-render") else { return }
        func popover(_ name: String, dark: Bool = false, _ setUp: (AppModel) -> Void) {
            let model = AppModel()
            setUp(model)
            save(MenuBarView(model: model, openMain: {}, openSettings: {}), size: nil, dark: dark, to: dir.appendingPathComponent(name + ".png"))
        }
        popover("on") { fill($0, approvals: 0) }
        popover("active") { fill($0, approvals: 2) }
        popover("active-dark", dark: true) { fill($0, approvals: 2) }
        popover("off") { fill($0, approvals: 0); $0.agent = .notRunning; $0.agentAtLogin = .notRegistered }
        popover("not-answering") { fill($0, approvals: 0); $0.agent = .notRunning }
        popover("needs-approval") { fill($0, approvals: 0); $0.agent = .notRunning; $0.agentAtLogin = .requiresApproval }
        let model = AppModel()
        fill(model, approvals: 0)
        let size = NSSize(width: 560, height: 560)
        let settings = Settings(approveFor: 300, notify: true, notifyUnlock: false, rules: [])
        save(SettingsView().environment(model), size: size, to: dir.appendingPathComponent("settings.png"))
        save(Form { ApprovalSettings(settings: settings) { _ in } }.formStyle(.grouped).environment(model), size: size, to: dir.appendingPathComponent("settings-approvals.png"))
        save(Form { NotificationSettings(settings: settings) { _ in } }.formStyle(.grouped).environment(model), size: size, to: dir.appendingPathComponent("settings-notifications.png"))
        save(AgentTab().environment(model), size: size, to: dir.appendingPathComponent("settings-agent.png"))
        exit(0)
    }

    private static func fill(_ model: AppModel, approvals: Int) {
        let iso = ISO8601DateFormatter()
        let tool = Criteria(key: "github", host: "github.com", app: "/Applications/iTerm.app", program: "/usr/bin/git")
        let all = [ActiveApproval(allow: tool, user: "git", until: iso.string(from: .now.addingTimeInterval(240)), untilLock: nil, rules: []),
                   ActiveApproval(allow: Criteria(key: "deploy", host: "git.example.com", app: nil, program: "/usr/bin/git"), user: "git", until: nil, untilLock: true, rules: [])]
        model.agentAtLogin = .enabled
        model.agent = .running(AgentState(version: AgentService.bundledVersion, pid: 0, since: iso.string(from: .now), socket: "/tmp/agent.sock",
                                          vault: "", unlocked: true, safeMode: false, approvals: approvals, active: Array(all.prefix(approvals))))
        func line(_ result: String, _ user: String, _ host: String, _ ago: TimeInterval) -> LogEntry {
            LogEntry(line: LogLine(time: iso.string(from: .now.addingTimeInterval(-ago)), result: result, key: "github", host: host, user: user, program: "git", chain: ""))
        }
        model.log = [line("signed", "git", "github.com", 60), line("denied", "root", "nas.a-rather-long-name.example.com", 4000), line("signed", "git", "github.com", 200_000)]
    }

    /// --selftest-windows DIR: opens the main window, Settings and the popover the way the menu bar
    /// does and says whether they appeared. Run with a test SSHVAULT_HOME and SSHVAULT_VAULT.
    static func windowsIfAsked(_ app: AppDelegate) {
        guard let dir = folder(after: "--selftest-windows") else { return }
        Task {
            func pause() async { try? await Task.sleep(for: .seconds(1)) }
            @MainActor func snapshot(_ view: NSView?, _ name: String) { if let view { draw(view, to: dir.appendingPathComponent(name)) } }
            await pause()
            NSApp.windows.filter { !($0 is NSPanel) && $0.isVisible && $0.canBecomeMain }.forEach { $0.close() }
            await pause()
            print("selftest: window after closing:", MainWindow.current != nil, "dock icon:", NSApp.activationPolicy() == .regular)
            MainWindow.open()
            await pause()
            let first = MainWindow.current
            print("selftest: window opened:", first != nil, "dock icon:", NSApp.activationPolicy() == .regular)
            MainWindow.open()
            await pause()
            print("selftest: opened again, same window:", first != nil && MainWindow.current === first,
                  "main windows:", NSApp.windows.filter { ($0.identifier?.rawValue ?? "").hasPrefix("main-") && $0.isVisible }.count)
            snapshot(first?.contentView?.superview, "main.png")
            first?.close()
            app.showSettings()
            await pause()
            let settings = NSApp.windows.first { $0.title == String(localized: "sshvault Settings") && $0.isVisible }
            print("selftest: settings opened:", settings != nil, "dock icon:", NSApp.activationPolicy() == .regular)
            snapshot(settings?.contentView?.superview, "settings-window.png")
            settings?.close()
            await pause()
            print("selftest: settings closed, dock icon:", NSApp.activationPolicy() == .regular)
            app.statusItem?.showPopover()
            await pause()
            print("selftest: popover shown:", app.statusItem?.popover.isShown == true, "dock icon:", NSApp.activationPolicy() == .regular)
            exit(0)
        }
    }

    private static func save(_ view: some View, size: NSSize?, dark: Bool = false, to url: URL) {
        let host = NSHostingView(rootView: view)
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size ?? host.fittingSize), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.contentView = host
        // On a screen (outside its visible area): some controls only lay out there.
        window.setFrameOrigin(NSPoint(x: -10_000, y: -10_000))
        window.orderFrontRegardless()
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        draw(host, to: url)
        window.close()
    }

    private static func draw(_ view: NSView, to url: URL) {
        guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.effectiveAppearance.performAsCurrentDrawingAppearance {
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
            NSColor.windowBackgroundColor.setFill()
            view.bounds.fill()
            NSGraphicsContext.restoreGraphicsState()
            view.cacheDisplay(in: view.bounds, to: rep)
        }
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
    }
}
#endif
