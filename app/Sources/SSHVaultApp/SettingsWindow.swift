import AppKit
import ServiceManagement
import SwiftUI

/// Owns the single Settings window (⌘, · popover · right-click menu). Changes apply at once.
@MainActor
final class SettingsWindowController {
    private let model: AppModel
    private var window: NSWindow?

    init(model: AppModel) { self.model = model }

    func show() {
        model.refreshServices()
        if window == nil {
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 560),
                                  styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
            window.title = String(localized: "sshvault Settings")
            window.contentView = NSHostingView(rootView: SettingsView().environment(model))
            window.isReleasedWhenClosed = false
            window.center()
            window.setFrameAutosaveName("Settings")
            self.window = window
        }
        DockIcon.show(true)
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

struct SettingsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        TabView {
            Tab("General", systemImage: "gearshape") { GeneralTab() }
            Tab("Approvals", systemImage: "checkmark.shield") { ConfigTab { ApprovalSettings(settings: $0, change: $1) } }
            Tab("Notifications", systemImage: "bell") { ConfigTab { NotificationSettings(settings: $0, change: $1) } }
            Tab("Agent", systemImage: "key") { AgentTab() }
        }
        .frame(minWidth: 520, minHeight: 420)
        .actionErrorAlert(model)
        // Login items also change in System Settings.
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            model.refreshServices()
        }
    }
}

extension View {
    /// Shows a failed change; in every window that starts changes.
    func actionErrorAlert(_ model: AppModel) -> some View {
        alert("sshvault", isPresented: Binding(get: { model.actionError != nil }, set: { if !$0 { model.actionError = nil } })) {
            Button("OK") { model.actionError = nil }
        } message: {
            Text(model.actionError ?? "")
        }
    }
}

struct GeneralTab: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                Toggle("Open at login", isOn: Binding(
                    get: { model.appAtLogin.isOn }, set: { model.setAppAtLogin($0) }))
                if model.appAtLogin == .requiresApproval {
                    LabeledContent("Allow sshvault under Login Items in System Settings.") {
                        Button("Open Login Items") { SMAppService.openSystemSettingsLoginItems() }
                    }
                }
            } footer: {
                Text("This is the app in the menu bar. The agent has its own switch there and runs without the app, too.")
            }
            UpdatesSection()
        }
        .formStyle(.grouped)
    }
}

/// A tab with settings from the config file: loads them, and follows changes made elsewhere
/// (a notification, the CLI). `change` saves one change on top of the file's current state.
struct ConfigTab<Content: View>: View {
    @Environment(AppModel.self) private var model
    @State private var settings: Settings?
    @ViewBuilder let content: (Settings, _ change: @escaping (@escaping (inout Settings) -> Void) -> Void) -> Content

    var body: some View {
        Form {
            if let settings {
                content(settings) { edit in
                    var new = settings
                    edit(&new)
                    self.settings = new // shown at once; load() puts it right if saving fails
                    Task {
                        _ = await model.updateSettings(edit)
                        await load()
                    }
                }
                .disabled(model.busy != nil)
            } else {
                ProgressView()
            }
        }
        .formStyle(.grouped)
        .task { await load() }
        .onChange(of: model.stateEvents) { if model.busy == nil { Task { await load() } } }
    }

    private func load() async {
        if let new = await model.loadSettings() { settings = new }
    }
}

struct ApprovalSettings: View {
    let settings: Settings
    let change: (@escaping (inout Settings) -> Void) -> Void
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            DurationPicker(title: "Remember an approval for",
                           seconds: Binding(get: { settings.approveFor }, set: { new in change { $0.approveFor = new } }))
        } footer: {
            Text("Applies per program, host and key. A screen lock or sleep drops all approvals.")
        }
        Section {
            LabeledContent("Approved tools") {
                HStack {
                    Text(verbatim: "\(settings.rules.count)")
                    Button("Show") { model.area = .approvals; MainWindow.open() }
                }
            }
        } footer: {
            Text("Approve a tool from the Activity or from a key's “Used by” list.")
        }
    }
}

struct NotificationSettings: View {
    let settings: Settings
    let change: (@escaping (inout Settings) -> Void) -> Void
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Toggle("After every signature",
                   isOn: Binding(get: { settings.notify }, set: { new in change { $0.notify = new } }))
            Toggle("When the vault is unlocked and locked again",
                   isOn: Binding(get: { settings.notifyUnlock }, set: { new in change { $0.notifyUnlock = new } }))
            HStack {
                Button("Send Test Notification") { Task { await model.testNotification() } }
                Button("Open Notification Settings") {
                    NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!)
                }
            }
        } footer: {
            Text("These notices disappear from Notification Center after a few seconds; exports, pairings and other changes to the vault stay. The first notification asks macOS for permission.")
        }
    }
}

/// The agent's state, restart and log. Its switch is in the menu bar.
struct AgentTab: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            Section {
                LabeledContent("Status", value: model.agentStatusText)
                if model.agentSwitch == .needsApproval {
                    LabeledContent("Allow sshvault under Login Items in System Settings.") {
                        Button("Open Login Items") { SMAppService.openSystemSettingsLoginItems() }
                    }
                }
                if let path = model.foreignAgentPath {
                    Label("Another sshvault agent is running (\((path as NSString).abbreviatingWithTildeInPath)). Stop it before using this one: brew services stop sshvault, or scripts/install.sh uninstall.",
                          systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                } else if model.agentOutdated, let st = model.agent.state {
                    Label("The running agent is \(st.version), this app \(AgentService.bundledVersion).", systemImage: "arrow.triangle.2.circlepath")
                        .foregroundStyle(.orange)
                }
                if let st = model.agent.state {
                    LabeledContent("Version", value: st.version)
                    LabeledContent("Running since", value: formatTime(st.since))
                    LabeledContent("Socket", value: (st.socket as NSString).abbreviatingWithTildeInPath)
                }
                HStack {
                    Button("Show Log") { NSWorkspace.shared.open(AgentService.logFile) }
                        .disabled(!FileManager.default.fileExists(atPath: AgentService.logFile.path))
                    if model.agentSwitch == .on {
                        Button("Restart Agent") { model.restartAgent() }
                    }
                }
            } footer: {
                Text("The agent signs SSH logins with the keys in the vault. Switch it on and off at the top of the menu bar popover; on, it also starts at every login.")
            }
        }
        .formStyle(.grouped)
    }
}
