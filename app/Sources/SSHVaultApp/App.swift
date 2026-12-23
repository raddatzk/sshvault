import SwiftUI
import UserNotifications

// sshvault.app (DESIGN.md, M6). M6.1: reads keys, activity and the agent's live state through
// the bundled CLI (--json) and the control socket. Editing follows in M6.2.

@main
struct SSHVaultApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        // The menu bar item is AppKit (StatusItemController) and has no openWindow of its own.
        let _ = MainWindow.openNew = { [openWindow] in openWindow(id: MainWindow.id) }
        WindowGroup("sshvault", id: MainWindow.id) {
            ContentView()
                .frame(minWidth: 760, minHeight: 480)
                .environment(appDelegate.model)
        }
        .commands {
            CommandGroup(after: .appInfo) { CheckForUpdatesButton() }
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { appDelegate.showSettings() }
                    .keyboardShortcut(",")
            }
            CommandGroup(replacing: .newItem) {
                Button("Generate Key…") { appDelegate.model.area = .keys; appDelegate.model.keySheet = .generate }
                    .keyboardShortcut("n")
                Button("Import Key…") { appDelegate.model.area = .keys; appDelegate.model.keySheet = .importKey }
                    .keyboardShortcut("i")
            }
        }
    }
}

/// The main window, for callers outside SwiftUI's scenes.
@MainActor
enum MainWindow {
    static let id = "main"
    static var openNew: (() -> Void)?

    /// SwiftUI names the windows of the group after its id ("main-AppWindow-1").
    static var current: NSWindow? {
        NSApp.windows.first { ($0.identifier?.rawValue ?? "").hasPrefix(id + "-") && ($0.isVisible || $0.isMiniaturized) }
    }

    static func open() {
        DockIcon.show(true)
        if let window = current { window.makeKeyAndOrderFront(nil) } else { openNew?() }
        NSApp.activate(ignoringOtherApps: true)
    }
}

/// The Dock icon (and the app menu) is shown while sshvault has a window open or minimized, and
/// hidden when the last one closes: the app keeps running in the menu bar, where "Open sshvault…"
/// brings the window back.
@MainActor
enum DockIcon {
    /// Set while Sparkle shows a modal alert (Updater): the Dock icon then stays without a window.
    static var modalAlert = false

    static func update() {
        let open = NSApp.windows.contains { w in
            !(w is NSPanel) && w.canBecomeMain && (w.isVisible || w.isMiniaturized)
        }
        show(open || modalAlert, activate: false)
    }

    /// activate: bring the app to the front with it (when the user asked for the window).
    static func show(_ on: Bool, activate: Bool = true) {
        let policy: NSApplication.ActivationPolicy = on ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        NSApp.setActivationPolicy(policy)
        if on && activate { NSApp.activate(ignoringOtherApps: true) }
    }
}

// Without a delegate, macOS delivers notifications of the frontmost app silently to
// Notification Center (no banner). The app is often frontmost when it notifies.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, @preconcurrency UNUserNotificationCenterDelegate {
    let model = AppModel()
    private(set) var statusItem: StatusItemController?

    func showSettings() { statusItem?.showSettings() }

    #if DEBUG
    func applicationWillFinishLaunching(_ notification: Notification) { SelfTest.renderIfAsked() }
    #endif

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = StatusItemController(model: model)
        model.start()
        #if DEBUG
        SelfTest.windowsIfAsked(self)
        #endif
        UNUserNotificationCenter.current().delegate = self
        // Dock icon only while a window is open; otherwise the app lives in the menu bar.
        let center = NotificationCenter.default
        // Occlusion changes when a window is shown or hidden (also one opened at launch, which
        // need not become key while the app is in the background).
        for name in [NSWindow.didChangeOcclusionStateNotification, NSWindow.didBecomeKeyNotification] {
            center.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { DockIcon.update() }
            }
        }
        center.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { _ in
            DispatchQueue.main.async { DockIcon.update() } // once the window is gone
        }
        // Launched without a window (at login with none restored): hide the icon once SwiftUI had
        // its chance to open one.
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { DockIcon.update() }
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .list, .sound])
    }
}

enum Area: String, CaseIterable, Identifiable {
    case keys = "Keys", hosts = "Hosts", devices = "Devices", recovery = "Recovery"
    case activity = "Activity", approvals = "Approvals"
    var id: String { rawValue }
    /// Literal keys, so that the compiler extracts them for the translations.
    var title: LocalizedStringKey {
        switch self {
        case .keys: return "Keys"
        case .hosts: return "Hosts"
        case .devices: return "Devices"
        case .recovery: return "Recovery"
        case .activity: return "Activity"
        case .approvals: return "Approvals"
        }
    }
    var symbol: String {
        switch self {
        case .keys: return "key"
        case .hosts: return "server.rack"
        case .devices: return "laptopcomputer.and.iphone"
        case .recovery: return "lifepreserver"
        case .activity: return "list.bullet.rectangle"
        case .approvals: return "checkmark.shield"
        }
    }
}

struct ContentView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationSplitView {
            List(Area.allCases, selection: Bindable(model).area) { area in
                Label(area.title, systemImage: area.symbol).tag(area)
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 200)
            .safeAreaInset(edge: .bottom, spacing: 0) { AgentStatusFooter() }
        } detail: {
            Group {
                if let st = model.status, !st.bound {
                    SetupView()
                } else {
                    switch model.area {
                    case .keys, .none: KeysView()
                    case .hosts: HostsView()
                    case .devices: DevicesView()
                    case .recovery: RecoveryView()
                    case .activity: ActivityView()
                    case .approvals: ApprovalsView()
                    }
                }
            }
            .overlay(alignment: .bottom) {
                if let busy = model.busy, model.keySheet == nil {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text(busy).font(.callout)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .background(.regularMaterial, in: Capsule())
                    .padding(.bottom, 16)
                }
            }
            .actionErrorAlert(model)
            .sheet(item: Bindable(model).allowRequest) { AllowSheet(criteria: $0) }
            .toolbar {
                ToolbarItem {
                    Button("End All Approvals", systemImage: "lock") { model.lockNow() }
                        .disabled(model.agent.state == nil)
                        .help("Drop approvals and the vault key, like a screen lock")
                }
                ToolbarItem {
                    Button("Reload", systemImage: "arrow.clockwise") { Task { await model.refresh() } }
                        .keyboardShortcut("r")
                }
            }
        }
    }
}

/// "Check for Updates…" in the app menu (Updater, Sparkle).
struct CheckForUpdatesButton: View {
    @State private var updater = Updater.shared

    var body: some View {
        Button("Check for Updates…") { updater.checkForUpdates() }
            .disabled(!updater.isAvailable || !updater.canCheck)
    }
}
