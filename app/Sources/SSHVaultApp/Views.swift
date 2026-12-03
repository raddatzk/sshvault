import AppKit
import ServiceManagement
import SwiftUI

// Main window areas (M6.2). Reading goes through the CLI's --json output, every change through
// a CLI command (Model.change), so the app never does more than the CLI.

enum KeySheet: Identifiable {
    case generate, importKey, export(Key), hosts(Key)
    var id: String {
        switch self {
        case .generate: return "generate"
        case .importKey: return "import"
        case .export(let k): return "export-" + k.id
        case .hosts(let k): return "hosts-" + k.id
        }
    }
}

struct KeySheetView: View {
    let sheet: KeySheet
    var body: some View {
        switch sheet {
        case .generate: GenerateSheet()
        case .importKey: ImportSheet()
        case .export(let k): ExportSheet(key: k)
        case .hosts(let k): EditHostsSheet(key: k)
        }
    }
}

struct KeysView: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Key.ID?
    @State private var removing: Key?

    var body: some View {
        HSplitView {
            Table(model.keys, selection: $selection) {
                TableColumn("Name", value: \.name)
                TableColumn("Type") { Text(shortType($0.type)) }
                    .width(min: 60, ideal: 80)
                TableColumn("Hosts") { key in
                    Text(hostsText(key)).foregroundStyle(key.hosts.isEmpty ? .secondary : .primary)
                }
                TableColumn("Fingerprint") { Text($0.fingerprint).font(.system(.body, design: .monospaced)) }
            }
            .contextMenu(forSelectionType: Key.ID.self) { ids in
                if let key = model.keys.first(where: { ids.contains($0.id) }) {
                    keyActions(key)
                }
            }
            .frame(minWidth: 380)
            if let key = model.keys.first(where: { $0.id == selection }) {
                KeyDetail(key: key, sheet: Bindable(model).keySheet, removing: $removing).frame(minWidth: 280, idealWidth: 320)
            }
        }
        .overlay {
            if model.keys.isEmpty && !model.loading {
                ContentUnavailableView {
                    Label("No keys", systemImage: "key")
                } description: {
                    if let error = model.error {
                        Text(error)
                    } else {
                        Text("Generate a new key or import an existing one.")
                    }
                } actions: {
                    if model.error == nil {
                        Button("Generate Key…") { model.keySheet = .generate }
                        Button("Import Key…") { model.keySheet = .importKey }
                    }
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Button("Generate Key…") { model.keySheet = .generate }
                    Button("Import Key…") { model.keySheet = .importKey }
                } label: {
                    Label("Add Key", systemImage: "plus")
                }
                .help("Generate or import a key")
            }
        }
        .sheet(item: Bindable(model).keySheet) { KeySheetView(sheet: $0) }
        .confirmationDialog("Remove “\(removing?.name ?? "")” from the vault?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { key in
            Button("Remove", role: .destructive) { Task { await model.remove(name: key.name) } }
        } message: { _ in
            Text("It is removed on all Macs. Services that only know this key will no longer accept you. This cannot be undone; export the key first if you may need it.")
        }
        .navigationTitle("Keys")
        .navigationSubtitle(String(localized: "\(model.keys.count) in the vault"))
    }

    @ViewBuilder
    private func keyActions(_ key: Key) -> some View {
        Button("Edit Hosts…") { model.keySheet = .hosts(key) }
        Button("Copy Verified Public Key") { Task { await model.copyVerifiedPublicKey(key) } }
        Button("Export…") { model.keySheet = .export(key) }
        Divider()
        Button("Remove…", role: .destructive) { removing = key }
    }
}

struct KeyDetail: View {
    @Environment(AppModel.self) private var model
    let key: Key
    @Binding var sheet: KeySheet?
    @Binding var removing: Key?

    var body: some View {
        Form {
            Section(key.name) {
                LabeledContent("Type", value: key.type)
                LabeledContent("Fingerprint") { Text(key.fingerprint).textSelection(.enabled).font(.system(.caption, design: .monospaced)) }
                LabeledContent("Created", value: formatTime(key.created))
                if !key.comment.isEmpty && key.comment != key.name { LabeledContent("Comment", value: key.comment) }
            }
            Section {
                if key.hosts.isEmpty {
                    LabeledContent("Hosts", value: String(localized: "any host"))
                }
                ForEach(key.hosts, id: \.self) { host in
                    LabeledContent(host) {
                        let aliases = key.aliases(of: host)
                        if !aliases.isEmpty {
                            Text(verbatim: aliases.map { "ssh \($0)" }.joined(separator: ", ")).font(.system(.body, design: .monospaced))
                        }
                    }
                }
                Button("Edit Hosts…") { sheet = .hosts(key) }
            } header: {
                Text("Hosts")
            }
            Section("Public key") {
                Text(key.publicKey).font(.system(.caption, design: .monospaced)).lineLimit(4)
                Button("Copy Verified Public Key") { Task { await model.copyVerifiedPublicKey(key) } }
                Text("The key shown here is read without unlocking and could have been changed in iCloud Drive. Copying unlocks the vault and copies the verified key, the one to put into authorized_keys.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section {
                Button("Export…") { sheet = .export(key) }
                Button("Remove from Vault…", role: .destructive) { removing = key }
            }
        }
        .formStyle(.grouped)
    }
}

// MARK: - Hosts

struct HostRow: Identifiable, Hashable {
    let host: String
    let key: Key
    var id: String { host + "\u{0}" + key.id }
}

struct HostsView: View {
    @Environment(AppModel.self) private var model
    @State private var sheet: KeySheet?

    private var rows: [HostRow] {
        model.keys.flatMap { key in key.hosts.map { HostRow(host: $0, key: key) } }
            .sorted { ($0.host, $0.key.name) < ($1.host, $1.key.name) }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let cfg = model.status?.sshConfig, !cfg.included {
                SSHConfigBanner(state: cfg)
            }
            Table(rows) {
                TableColumn("Host") { Text($0.host) }
                TableColumn("Key") { Text($0.key.name) }
                TableColumn("Connect with") { row in
                    Text(connectHint(row)).font(.system(.body, design: .monospaced)).foregroundStyle(.secondary)
                }
                // An icon instead of "Edit…": the text wrapped in the narrow column (German).
                TableColumn("") { row in
                    Button { sheet = .hosts(row.key) } label: {
                        Image(systemName: "pencil")
                    }
                    .buttonStyle(.borderless)
                    .help("Edit Hosts…")
                    .accessibilityLabel("Edit Hosts…")
                    .frame(maxWidth: .infinity)
                }.width(28)
            }
            .contextMenu(forSelectionType: HostRow.ID.self) { ids in
                if let row = row(for: ids) {
                    Button("Edit Hosts…") { sheet = .hosts(row.key) }
                }
            } primaryAction: { ids in
                if let row = row(for: ids) { sheet = .hosts(row.key) }
            }
            let anyKeys = model.keys.filter { $0.hosts.isEmpty }
            if !anyKeys.isEmpty {
                Text("Offered to any host: \(anyKeys.map(\.name).joined(separator: ", "))")
                    .font(.callout).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
        }
        .overlay {
            if rows.isEmpty && !model.loading {
                ContentUnavailableView("No host assignments", systemImage: "server.rack",
                                       description: Text("Assign hosts to a key under Keys → Edit Hosts. A key without hosts is offered to any host."))
            }
        }
        .sheet(item: $sheet) { KeySheetView(sheet: $0) }
        .navigationTitle("Hosts")
    }

    private func row(for ids: Set<HostRow.ID>) -> HostRow? {
        guard let id = ids.first else { return nil }
        return rows.first { $0.id == id }
    }

    private func connectHint(_ row: HostRow) -> String {
        if let alias = row.key.aliases(of: row.host).first { return "ssh \(alias)" }
        if row.host.contains("*") || row.host.hasPrefix("SHA256:") { return "" }
        return "ssh \(row.host)"
    }
}

struct SSHConfigBanner: View {
    let state: SSHConfigState
    private let line = "Include ~/.ssh/sshvault/config"

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.title3)
            VStack(alignment: .leading, spacing: 4) {
                Text("~/.ssh/config does not include the sshvault config").font(.callout.weight(.medium))
                Text("Without it, ssh does not pick the right key per host and aliases do not work. Add this line at the top of ~/.ssh/config:")
                    .font(.callout).foregroundStyle(.secondary)
                Text(line).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            }
            Spacer()
            Button("Copy Line") { copy(line) }
        }
        .padding(12)
        .background(.orange.opacity(0.08))
    }
}

// MARK: - Activity

struct ActivityView: View {
    @Environment(AppModel.self) private var model
    @State private var search = ""
    @State private var result = "all"
    @State private var confirmingClear = false

    private var filtered: [LogEntry] {
        model.log.filter { e in
            (result == "all" || e.line.result == result || (result == "exported" && e.line.result.hasPrefix("exported")))
                && (search.isEmpty || [e.line.key, e.line.host ?? "", e.line.program, e.line.app ?? "", e.line.user ?? ""]
                    .contains { $0.localizedCaseInsensitiveContains(search) })
        }
    }

    var body: some View {
        Table(filtered) {
            TableColumn("Time") { Text(formatTime($0.line.time)) }.width(min: 120, ideal: 140)
            TableColumn("Result") { entry in
                Label(resultTitle(entry.line.result), systemImage: resultSymbol(entry.line.result))
                    .foregroundStyle(entry.line.result == "signed" ? Color.primary : Color.orange)
            }.width(min: 80, ideal: 110)
            TableColumn("Key") { Text($0.line.key) }
            TableColumn("Host") { Text(hostText($0.line)) }
            TableColumn("Program") { entry in
                Text([entry.line.program, entry.line.app].compactMap { $0 }.joined(separator: " – "))
                    .help(entry.line.chain)
            }
            TableColumn("Note") { Text($0.line.error ?? "").foregroundStyle(.secondary).help($0.line.error ?? "") }
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Key, host or program")
        .toolbar {
            ToolbarItem {
                Picker("Result", selection: $result) {
                    Text("All").tag("all")
                    Text("Signed").tag("signed")
                    Text("Denied").tag("denied")
                    Text("Exported").tag("exported")
                }
                .pickerStyle(.menu)
            }
            ToolbarItem {
                Button("Clear Activity…", systemImage: "trash") { confirmingClear = true }
                    .disabled(model.log.isEmpty)
            }
        }
        .confirmationDialog("Clear the activity log?", isPresented: $confirmingClear) {
            Button("Clear", role: .destructive) { Task { await model.clearLog() } }
        } message: {
            Text("All entries are removed on this Mac. One entry records that the log was cleared.")
        }
        .overlay {
            if filtered.isEmpty && !model.loading {
                ContentUnavailableView(model.log.isEmpty ? "No activity yet" : "No matches", systemImage: "list.bullet.rectangle",
                                       description: Text(model.log.isEmpty ? "Signatures, refusals and exports appear here." : "Change the search or the result filter."))
            }
        }
        .navigationTitle("Activity")
    }
}

// MARK: - Settings

private let durations: [(Int, LocalizedStringKey)] = [(0, "Ask every time"), (30, "30 seconds"), (60, "1 minute"), (120, "2 minutes"),
                                                     (300, "5 minutes"), (600, "10 minutes"), (900, "15 minutes")]

private struct DurationPicker: View {
    let title: LocalizedStringKey
    @Binding var seconds: Int
    /// In a rule: also "Until the screen locks" and "Default duration" (the rule sets none).
    var inRule = false
    var body: some View {
        Picker(title, selection: $seconds) {
            if inRule { Text("Default duration").tag(Settings.Rule.unsetTag) }
            ForEach(durations, id: \.0) { Text($0.1).tag($0.0) }
            if inRule { Text("Until the screen locks").tag(Settings.Rule.untilLockTag) }
            if seconds >= 0 && !durations.contains(where: { $0.0 == seconds }) { Text("\(seconds) seconds").tag(seconds) }
        }
    }
}

/// Whether a rule notifies: nil leaves it to the setting above.
private struct NotifyPicker: View {
    @Binding var notify: Bool?
    var body: some View {
        Picker("Notification", selection: $notify) {
            Text("Default notification").tag(Bool?.none)
            Text("Notify").tag(Bool?.some(true))
            Text("Don't notify").tag(Bool?.some(false))
        }
    }
}

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var saved: Settings?
    @State private var edited: Settings?

    var body: some View {
        Group {
            if let binding = Binding($edited) {
                form(binding)
            } else {
                ProgressView()
            }
        }
        .task { await load() }
        .navigationTitle("Settings")
    }

    private func load() async {
        if let s = await model.loadSettings() { saved = s; edited = s }
    }

    /// Names from the activity for the menus: only bare names (apps in Applications, programs in
    /// system folders); others show as a path and need the full path in a rule.
    static func names(_ all: [String]) -> [String] {
        Array(Set(all.filter { !$0.isEmpty && !$0.hasPrefix("/") && !$0.hasPrefix("~") && $0 != "unknown program" })).sorted()
    }

    @ViewBuilder
    private func form(_ s: Binding<Settings>) -> some View {
        Form {
            Section {
                DurationPicker(title: "Remember an approval for", seconds: s.approveFor)
                Text("Applies per program, host and key. A screen lock or sleep drops all approvals.")
                    .font(.caption).foregroundStyle(.secondary)
                Text("A rule can remember an approval until the screen locks. Saving such a rule asks for Touch ID. Meant for keys that can only read, such as a deploy key for fetching in the background.")
                    .font(.caption).foregroundStyle(.secondary)
            } header: { Text("Approvals") }
            Section {
                Toggle("After every signature", isOn: s.notify)
                Toggle("When the vault is unlocked and locked again", isOn: s.notifyUnlock)
                HStack {
                    Button("Send Test Notification") { Task { await model.testNotification() } }
                    Button("Open Notification Settings") {
                        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!)
                    }
                }
            } header: {
                Text("Notifications")
            } footer: {
                Text("These notices disappear from Notification Center after a few seconds; exports, pairings and other changes to the vault stay. The first notification asks macOS for permission.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            RulesSection(title: "Host rules", placeholder: "github.com *.example.com", rules: s.hosts,
                         suggestions: Array(Set(model.keys.flatMap(\.hosts))).sorted(), menuHelp: "Add a host of your keys",
                         footer: "For matching hosts, from known_hosts. The first matching rule applies.")
            RulesSection(title: "Key rules", placeholder: "prod staging-*", rules: s.keys,
                         suggestions: model.keys.map(\.name).sorted(), menuHelp: "Add a key",
                         footer: "For keys by name. Patterns like staging-* work too. If rules of several kinds match, the shorter duration applies, and notifying wins over not notifying.")
            RulesSection(title: "App rules", placeholder: "Claude, IntelliJ IDEA", rules: s.apps,
                         suggestions: Self.names(model.log.compactMap(\.line.app)), menuHelp: "Add an app from the activity",
                         footer: "For the app a request comes from: by name for apps in Applications, otherwise by full path. Separate several with commas.",
                         separators: [","])
            RulesSection(title: "Program rules", placeholder: "git, scp", rules: s.programs,
                         suggestions: Self.names(model.log.map(\.line.program)), menuHelp: "Add a program from the activity",
                         footer: "For the program that started ssh, such as git: by name for programs in system and Homebrew folders, otherwise by full path.",
                         separators: [","])
            AgentSection()
        }
        .formStyle(.grouped)
        .toolbar {
            ToolbarItem {
                Button("Revert") { edited = saved }.disabled(edited == saved)
            }
            ToolbarItem {
                Button("Save") {
                    guard var e = edited else { return }
                    // An empty rule (added but not filled in) is left out instead of failing.
                    e.hosts.removeAll(where: \.isEmpty)
                    e.keys.removeAll(where: \.isEmpty)
                    e.apps.removeAll(where: \.isEmpty)
                    e.programs.removeAll(where: \.isEmpty)
                    Task { if await model.saveSettings(e) { await load() } }
                }
                .keyboardShortcut("s")
                .disabled(edited == saved || model.busy != nil)
            }
        }
    }
}

private struct RulesSection: View {
    let title: LocalizedStringKey
    let placeholder: String
    @Binding var rules: [Settings.Rule]
    let suggestions: [String]
    let menuHelp: LocalizedStringKey
    let footer: LocalizedStringKey
    /// Between patterns; apps and programs only split at commas (names with spaces).
    var separators: Set<Character> = [" ", ","]

    var body: some View {
        Section {
            ForEach($rules) { $rule in
                RuleRow(rule: $rule, placeholder: placeholder, suggestions: suggestions, menuHelp: menuHelp, separators: separators) {
                    rules.removeAll { $0.id == rule.id }
                }
            }
            Button("Add Rule") { rules.append(.init(patterns: [], approveFor: 0)) }
        } header: {
            Text(title)
        } footer: {
            Text(footer).font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// One rule: free text for patterns (globs allowed), plus a menu with the known keys or hosts.
/// The text is kept as typed, so spaces and commas between patterns survive while typing.
private struct RuleRow: View {
    @Binding var rule: Settings.Rule
    let placeholder: String
    let suggestions: [String]
    let menuHelp: LocalizedStringKey
    let separators: Set<Character>
    let remove: () -> Void
    @Environment(AppModel.self) private var model
    @State private var text = ""

    private func split(_ s: String) -> [String] {
        s.split(whereSeparator: { separators.contains($0) }).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    private var joiner: String { separators.contains(" ") ? " " : ", " }

    var body: some View {
        HStack {
            TextField("Patterns", text: $text, prompt: Text(placeholder))
                .labelsHidden()
                .onChange(of: text) { _, new in
                    rule.patterns = split(new)
                }
            if !suggestions.isEmpty {
                Menu {
                    ForEach(suggestions, id: \.self) { name in
                        Button { toggle(name) } label: {
                            if rule.patterns.contains(name) {
                                Label(name, systemImage: "checkmark")
                            } else {
                                Text(name)
                            }
                        }
                    }
                } label: {
                    Image(systemName: "plus.circle")
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .help(menuHelp)
            }
            if rule.needsConfirmation {
                Button("Confirm…") { Task { _ = await model.confirmUntilLock() } }
                    .help("Not confirmed with Touch ID yet: counts as 15 minutes until then.")
            }
            DurationPicker(title: "", seconds: $rule.duration, inRule: true).labelsHidden().frame(width: 170)
            NotifyPicker(notify: $rule.notify).labelsHidden().frame(width: 150)
            Button(role: .destructive, action: remove) {
                Image(systemName: "minus.circle")
            }
            .buttonStyle(.borderless)
            .help("Remove rule")
        }
        .onAppear { text = rule.patterns.joined(separator: joiner) }
        .onChange(of: rule.patterns) { _, new in
            // Revert or the menu changed the patterns: show them, unless the text already says so.
            if split(text) != new {
                text = new.joined(separator: joiner)
            }
        }
    }

    private func toggle(_ name: String) {
        var p = rule.patterns
        if let i = p.firstIndex(of: name) { p.remove(at: i) } else { p.append(name) }
        rule.patterns = p
        text = p.joined(separator: " ")
    }
}

/// Settings → Agent: start at login, state, restart, log.
struct AgentSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            Toggle("Run the agent at login", isOn: Binding(
                get: { model.agentAtLogin.isOn }, set: { model.setAgentAtLogin($0) }))
            if model.agentAtLogin == .requiresApproval {
                HStack {
                    Text("Allow sshvault under Login Items in System Settings.").foregroundStyle(.orange)
                    Spacer()
                    Button("Open Login Items") { SMAppService.openSystemSettingsLoginItems() }
                }
            }
            Toggle("Open sshvault at login (menu bar)", isOn: Binding(
                get: { model.appAtLogin.isOn }, set: { model.setAppAtLogin($0) }))
            if let path = model.foreignAgentPath {
                Label("Another sshvault agent is running (\((path as NSString).abbreviatingWithTildeInPath)). Stop it before using this one: brew services stop sshvault, or scripts/install.sh uninstall.",
                      systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).font(.callout)
            } else if model.agentOutdated, let st = model.agent.state {
                HStack {
                    Label("The running agent is \(st.version), this app \(AgentService.bundledVersion).", systemImage: "arrow.triangle.2.circlepath")
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Restart Agent") { model.restartAgent() }
                }
            }
            if let st = model.agent.state {
                LabeledContent("Version", value: st.version)
                LabeledContent("Running since", value: formatTime(st.since))
                LabeledContent("Socket", value: (st.socket as NSString).abbreviatingWithTildeInPath)
            }
            HStack {
                Button("Show Log") { NSWorkspace.shared.open(AgentService.logFile) }
                    .disabled(!FileManager.default.fileExists(atPath: AgentService.logFile.path))
                if model.agentAtLogin == .enabled {
                    Button("Restart Agent") { model.restartAgent() }
                }
            }
        } header: {
            Text("Agent")
        } footer: {
            Text("The agent signs SSH logins with the keys in the vault. It runs in the background, also while this window is closed.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .onAppear { model.refreshServices() }
    }
}

/// Agent state at the bottom of the sidebar.
struct AgentStatusFooter: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: model.agent.symbol)
                    .font(.title2)
                    .foregroundStyle(model.agent.tint)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 1) {
                    Text(model.agent.title).font(.callout.weight(.medium))
                    Text(model.agent.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer(minLength: 0)
            }
            .help(model.agent.detail)
            .accessibilityElement(children: .combine)
            if case .notRunning = model.agent, model.agentAtLogin != .requiresApproval, model.status?.bound == true {
                Button("Start Agent") {
                    if model.agentAtLogin == .enabled { model.restartAgent() } else { model.setAgentAtLogin(true) }
                }
                    .controlSize(.small)
                    .frame(maxWidth: .infinity)
                    .help("Run the agent now and at every login")
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }
}

extension AgentLink {
    var symbol: String {
        switch self {
        case .connecting: return "ellipsis.circle"
        case .notRunning: return "lock.slash"
        case .running(let s) where s.safeMode: return "exclamationmark.lock"
        case .running(let s): return s.unlocked ? "lock.open" : "lock"
        }
    }

    var tint: Color {
        switch self {
        case .running(let s) where s.safeMode: return .orange
        case .running(let s) where s.unlocked: return .green
        case .notRunning: return .red
        default: return .secondary
        }
    }

    var title: String {
        switch self {
        case .connecting: return String(localized: "Connecting…")
        case .notRunning: return String(localized: "Agent not running")
        case .running(let s) where s.safeMode: return String(localized: "Safe mode")
        case .running(let s): return s.unlocked ? String(localized: "Unlocked") : String(localized: "Locked")
        }
    }

    /// One short line under the title.
    var subtitle: String {
        switch self {
        case .connecting: return String(localized: "Looking for the agent")
        case .notRunning: return String(localized: "Nothing gets signed")
        case .running(let s) where s.safeMode: return String(localized: "Asks for every signature")
        case .running(let s) where s.approvals > 0:
            return s.approvals == 1 ? String(localized: "1 active approval") : String(localized: "\(s.approvals) active approvals")
        case .running(let s): return s.unlocked ? String(localized: "Until the screen locks") : String(localized: "Asks for Touch ID")
        }
    }

    var detail: String {
        switch self {
        case .connecting: return String(localized: "Connecting to the agent")
        case .notRunning: return String(localized: "The sshvault agent is not running, so SSH does not use sshvault keys.")
        case .running(let s):
            var parts = [String(localized: "Agent \(s.version), pid \(s.pid)")]
            if s.safeMode { parts.append(String(localized: "lock watcher not running: nothing is remembered")) }
            parts.append(s.unlocked ? String(localized: "vault key in memory") : String(localized: "vault key not in memory"))
            if s.approvals > 0 { parts.append(String(localized: "\(s.approvals) active approvals")) }
            return parts.joined(separator: " · ")
        }
    }

    var state: AgentState? {
        if case .running(let s) = self { return s }
        return nil
    }
}

// MARK: - Formatting

func shortType(_ type: String) -> String {
    switch type {
    case "ssh-ed25519": return "ed25519"
    case "ecdsa-sha2-nistp256": return "ECDSA P-256"
    case "ssh-rsa": return "RSA"
    default: return type
    }
}

func hostsText(_ key: Key) -> String {
    guard !key.hosts.isEmpty else { return String(localized: "any host") }
    return key.hosts.map { host in
        let aliases = key.aliases(of: host)
        return aliases.isEmpty ? host : String(localized: "\(host) (alias \(aliases.joined(separator: ", ")))")
    }.joined(separator: ", ")
}

func resultTitle(_ result: String) -> String {
    switch result {
    case "signed": return String(localized: "signed")
    case "denied": return String(localized: "denied")
    case "exported": return String(localized: "exported")
    case "exported-unencrypted": return String(localized: "exported unencrypted")
    case "paired": return String(localized: "Mac approved")
    case "recovery-set-up": return String(localized: "recovery set up")
    case "recovery-replaced": return String(localized: "recovery replaced")
    case "rotated": return String(localized: "vault key rotated")
    case "device-removed": return String(localized: "Mac removed")
    case "reset": return String(localized: "reset")
    case "log-cleared": return String(localized: "log cleared")
    case "until-lock-allowed": return String(localized: "until-lock allowed")
    default: return result
    }
}

func hostText(_ l: LogLine) -> String {
    var host = l.host ?? l.hostFp.map { String($0.prefix(18)) + "…" } ?? ""
    if let user = l.user, !user.isEmpty, !host.isEmpty { host = "\(user)@\(host)" }
    return host
}

func resultSymbol(_ result: String) -> String {
    switch result {
    case "signed": return "checkmark.circle"
    case "denied": return "xmark.circle"
    case "log-cleared": return "trash"
    case "until-lock-allowed": return "lock.open"
    default: return "square.and.arrow.up"
    }
}

private let isoParser = ISO8601DateFormatter()

func formatTime(_ s: String) -> String {
    guard let d = isoParser.date(from: s) else { return s }
    return d.formatted(date: .abbreviated, time: .shortened)
}
