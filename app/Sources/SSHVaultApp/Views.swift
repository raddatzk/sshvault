import AppKit
import ServiceManagement
import SwiftUI

// Main window areas (M6.2). Reading goes through the CLI's --json output, every change through
// a CLI command (Model.change), so the app never does more than the CLI.

enum KeySheet: Identifiable {
    case generate, importKey, export(Key), hosts(Key), rename(Key)
    var id: String {
        switch self {
        case .generate: return "generate"
        case .importKey: return "import"
        case .export(let k): return "export-" + k.id
        case .hosts(let k): return "hosts-" + k.id
        case .rename(let k): return "rename-" + k.id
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
        case .rename(let k): RenameSheet(key: k)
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
        Button("Rename…") { model.keySheet = .rename(key) }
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
            UsedBySection(key: key)
            Section("Public key") {
                Text(key.publicKey).font(.system(.caption, design: .monospaced)).lineLimit(4)
                Button("Copy Verified Public Key") { Task { await model.copyVerifiedPublicKey(key) } }
                Text("The key shown here is read without unlocking and could have been changed in iCloud Drive. Copying unlocks the vault and copies the verified key, the one to put into authorized_keys.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section {
                Button("Rename…") { sheet = .rename(key) }
                Button("Export…") { sheet = .export(key) }
                Button("Remove from Vault…", role: .destructive) { removing = key }
            }
        }
        .formStyle(.grouped)
    }
}

/// The tools that used a key, from the activity, each with a button to approve it.
struct UsedBySection: View {
    @Environment(AppModel.self) private var model
    let key: Key
    @State private var allowing: Criteria?
    @State private var rules: [Settings.Rule] = []

    private struct Use: Identifiable {
        let criteria: Criteria
        let last: String
        var count: Int
        var id: String { criteria.id }
    }

    /// Newest first, one row per tool and host.
    private var uses: [Use] {
        var out: [Use] = []
        for entry in model.log where entry.line.key == key.name {
            guard let c = entry.line.allow else { continue }
            if let i = out.firstIndex(where: { $0.criteria == c }) {
                out[i].count += 1
            } else {
                out.append(Use(criteria: c, last: entry.line.time, count: 1))
            }
        }
        return out
    }

    var body: some View {
        Section {
            if uses.isEmpty {
                Text("Not used since the activity log was started or cleared.").foregroundStyle(.secondary)
            }
            ForEach(uses) { use in
                HStack {
                    CriteriaText(criteria: use.criteria, showKey: false)
                    Spacer()
                    Text("\(use.count)× · \(formatTime(use.last))").font(.caption).foregroundStyle(.secondary)
                    if rules.contains(where: { $0.criteria == use.criteria }) {
                        Button("Approved…") { allowing = use.criteria }
                    } else {
                        Button("Allow…") { allowing = use.criteria }
                    }
                }
            }
        } header: {
            Text("Used by")
        }
        .sheet(item: $allowing, onDismiss: { Task { await loadRules() } }) { AllowSheet(criteria: $0) }
        .task(id: key.id) { await loadRules() }
    }

    private func loadRules() async {
        rules = await model.loadSettings()?.rules ?? []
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
    @State private var selection = Set<LogEntry.ID>()
    @State private var allowing: Criteria?

    private var filtered: [LogEntry] {
        model.log.filter { e in
            (result == "all" || e.line.result == result || (result == "exported" && e.line.result.hasPrefix("exported")))
                && (search.isEmpty || [e.line.key, e.line.host ?? "", e.line.program, e.line.app ?? "", e.line.user ?? ""]
                    .contains { $0.localizedCaseInsensitiveContains(search) })
        }
    }

    var body: some View {
        Table(filtered, selection: $selection) {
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
        .contextMenu(forSelectionType: LogEntry.ID.self) { ids in
            if ids.count == 1, let entry = filtered.first(where: { $0.id == ids.first }), let allow = entry.line.allow {
                Button("Allow This Tool…") { allowing = allow }
            }
        }
        .sheet(item: $allowing) { AllowSheet(criteria: $0) }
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

private let durations: [(Int, LocalizedStringResource)] = [(0, "Ask every time"), (30, "30 seconds"), (60, "1 minute"), (120, "2 minutes"),
                                                     (300, "5 minutes"), (600, "10 minutes"), (900, "15 minutes")]

private struct DurationPicker: View {
    let title: LocalizedStringKey
    @Binding var seconds: Int
    /// In a rule: also "Until the screen locks" and "Default" (the rule sets none).
    var inRule = false
    /// The setting a rule without a duration falls back to, shown with "Default".
    var standard: Int?
    var body: some View {
        Picker(title, selection: $seconds) {
            if inRule {
                if let standard {
                    Text("Default (\(durationText(standard)))").tag(Settings.Rule.unsetTag)
                } else {
                    Text("Default duration").tag(Settings.Rule.unsetTag)
                }
            }
            ForEach(durations, id: \.0) { Text($0.1).tag($0.0) }
            if inRule { Text("Until the screen locks").tag(Settings.Rule.untilLockTag) }
            if seconds >= 0 && !durations.contains(where: { $0.0 == seconds }) { Text("\(seconds) seconds").tag(seconds) }
        }
    }
}

private func durationText(_ seconds: Int) -> String {
    if let d = durations.first(where: { $0.0 == seconds }) { return String(localized: d.1) }
    return String(localized: "\(seconds) seconds")
}

/// Whether a rule notifies: nil leaves it to the setting "After every signature".
private struct NotifyPicker: View {
    @Binding var notify: Bool?
    /// That setting, shown with "Default".
    var standard: Bool?
    var body: some View {
        Picker("Notification", selection: $notify) {
            if let standard {
                Text("Default (\(standard ? String(localized: "Notify") : String(localized: "Don't notify")))").tag(Bool?.none)
            } else {
                Text("Default notification").tag(Bool?.none)
            }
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

    @ViewBuilder
    private func form(_ s: Binding<Settings>) -> some View {
        Form {
            Section {
                DurationPicker(title: "Remember an approval for", seconds: s.approveFor)
                Text("Applies per program, host and key. A screen lock or sleep drops all approvals.")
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
            ApprovalsSection(rules: s.wrappedValue.rules)
            AgentSection()
            UpdatesSection()
        }
        .formStyle(.grouped)
        .toolbar {
            ToolbarItem {
                Button("Revert") { edited = saved }.disabled(edited == saved)
            }
            ToolbarItem {
                Button("Save") {
                    guard let e = edited else { return }
                    Task { if await model.saveSettings(e) { await load() } }
                }
                .keyboardShortcut("s")
                .disabled(edited == saved || model.busy != nil)
            }
        }
    }
}

/// Settings → Approvals: where the approved tools are (they have their own page).
private struct ApprovalsSection: View {
    let rules: [Settings.Rule]
    @Environment(AppModel.self) private var model

    var body: some View {
        Section {
            LabeledContent("Approved tools") {
                HStack {
                    Text(verbatim: "\(rules.count)")
                    Button("Show") { model.area = .approvals }
                }
            }
        } header: {
            Text("Approved tools")
        } footer: {
            Text("Approve a tool from the Activity or from a key's “Used by” list.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// What signs without asking right now, and the rules (from config) that say how long an approval
/// is remembered. Rules are changed and removed through the same sheet that approves a tool from
/// the activity. Changes are saved right away.
struct ApprovalsView: View {
    @Environment(AppModel.self) private var model
    @State private var settings: Settings?
    @State private var editing: Criteria?

    private var active: [ActiveApproval] { model.agent.state?.active ?? [] }

    var body: some View {
        Group {
            if let s = settings {
                // A grouped Form like Settings: a List cuts its section footer to one line.
                Form {
                    Section {
                        if active.isEmpty { Text("Nothing. The next login asks for Touch ID.").foregroundStyle(.secondary) }
                        ForEach(active) { a in
                            ActiveApprovalRow(approval: a) { editing = a.allow }
                        }
                    } header: {
                        Text("Active now")
                    } footer: {
                        Text("Approved with Touch ID and remembered: these log in without asking until the time runs out or the screen locks. Removing a rule ends its approvals too.")
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Section {
                        if s.rules.isEmpty {
                            Text("No approved tools yet.").foregroundStyle(.secondary)
                        }
                        LabeledContent("All other tools", value: durationText(s.approveFor))
                    } header: {
                        Text("Rules: how long an approval is remembered")
                    } footer: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Approve a tool from the Activity or from a key's “Used by” list.")
                            Text("A rule applies when its key, host, app and program all match; if several match, the shorter duration applies. Until the screen locks is meant for keys that can only read, such as a deploy key for fetching in the background.")
                        }
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                    ForEach(s.rulesByHost, id: \.host) { group in
                        Section(group.host ?? String(localized: "any host")) {
                            ForEach(group.rules) { rule in
                                ApprovalRow(rule: rule, standard: s, active: active.contains { $0.rules.contains(rule.criteria) }) {
                                    editing = rule.criteria
                                }
                                .contextMenu {
                                    Button("Edit…") { editing = rule.criteria }
                                    Button("Remove Approval", role: .destructive) {
                                        Task { if await model.removeApproval(rule.criteria) { await load() } }
                                    }
                                }
                            }
                        }
                    }
                }
                .formStyle(.grouped)
            } else {
                ProgressView()
            }
        }
        .task { await load() }
        // Rules also change outside this page, e.g. from a notification.
        .onChange(of: model.stateEvents) { Task { await load() } }
        .sheet(item: $editing, onDismiss: { Task { await load() } }) { AllowSheet(criteria: $0) }
        .navigationTitle("Approvals")
    }

    private func load() async {
        guard let new = await model.loadSettings() else { return }
        // Each load gives the rules new ids; replace them only if something changed.
        if let old = settings, old.sameContent(as: new) { return }
        settings = new
    }
}

private struct ActiveApprovalRow: View {
    let approval: ActiveApproval
    let allow: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Circle().fill(.green).frame(width: 8, height: 8).accessibilityHidden(true)
            CriteriaText(criteria: approval.allow, user: approval.user)
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                if approval.untilLock == true {
                    Text("Until the screen locks")
                } else if let end = approval.until.flatMap(parseTime) {
                    Text(timerInterval: Date.now...max(end, .now), countsDown: true).monospacedDigit()
                }
                Text(approval.rules.isEmpty ? "Default duration" : "By a rule")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if approval.rules.isEmpty { Button("Allow…", action: allow) }
        }
        .padding(.vertical, 2)
    }
}

private struct ApprovalRow: View {
    let rule: Settings.Rule
    let standard: Settings
    let active: Bool
    let edit: () -> Void
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 12) {
            CriteriaText(criteria: rule.criteria, showHost: false) // the group's header
            if active {
                Text("Active").font(.caption.weight(.medium)).foregroundStyle(.green)
                    .padding(.horizontal, 6).padding(.vertical, 1)
                    .background(.green.opacity(0.15), in: Capsule())
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                Text(verbatim: duration)
                Text(verbatim: notification).font(.caption).foregroundStyle(.secondary)
            }
            if rule.needsConfirmation {
                Button("Confirm…") { Task { _ = await model.confirmUntilLock() } }
                    .help("Not confirmed with Touch ID yet: counts as 15 minutes until then.")
            }
            Button("Edit…", action: edit)
        }
        .padding(.vertical, 2)
    }

    private var duration: String {
        switch rule.duration {
        case Settings.Rule.untilLockTag: return String(localized: "Until the screen locks")
        case Settings.Rule.unsetTag: return String(localized: "Default (\(durationText(standard.approveFor)))")
        case let s: return durationText(s)
        }
    }

    private var notification: String {
        let text = (rule.notify ?? standard.notify) ? String(localized: "Notify") : String(localized: "Don't notify")
        return rule.notify == nil ? String(localized: "Default (\(text))") : text
    }
}

/// Key, host and tool of a rule in one line, the tool as in Activity (“git – Claude”).
struct CriteriaText: View {
    let criteria: Criteria
    var showKey = true
    var showHost = true
    var user: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: tool).lineLimit(1).truncationMode(.middle).help(tool)
            Text(verbatim: target).font(.caption).foregroundStyle(.secondary).lineLimit(1)
        }
    }

    private var tool: String {
        let parts = [criteria.program, criteria.app].compactMap { $0 }.map(shortHome)
        return parts.isEmpty ? String(localized: "any program") : parts.joined(separator: " – ")
    }

    private var target: String {
        [showKey ? criteria.key ?? (showHost ? nil : String(localized: "any key")) : nil, (showHost ? criteria.host : nil).map { host in user.map { "\($0)@\(host)" } ?? host }].compactMap { $0 }.joined(separator: " · ")
    }
}

private func shortHome(_ path: String) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    return path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
}

/// Approves a tool for a key and host, from an entry of the activity.
struct AllowSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let criteria: Criteria
    @State private var duration = 300
    @State private var notify: Bool?
    @State private var existing = false
    @State private var settings: Settings?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Allow This Tool").font(.title2.bold())
            Form {
                LabeledContent("Key", value: criteria.key ?? String(localized: "any key"))
                LabeledContent("Host", value: criteria.host ?? String(localized: "any host"))
                LabeledContent("App", value: criteria.app.map(shortHome) ?? String(localized: "any app"))
                LabeledContent("Program", value: criteria.program.map(shortHome) ?? String(localized: "any program"))
                DurationPicker(title: "Remember an approval for", seconds: $duration, inRule: true,
                               standard: settings?.approveFor)
                NotifyPicker(notify: $notify, standard: settings?.notify)
            }
            .formStyle(.grouped)
            Text("Everything this app starts counts as this app, including commands of an AI agent. Until the screen locks is meant for keys that can only read; saving it asks for Touch ID.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                if existing {
                    Button("Remove Approval", role: .destructive) {
                        Task { if await model.removeApproval(criteria) { dismiss() } }
                    }
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Allow") {
                    Task { if await model.allow(criteria, duration: duration, notify: notify) { dismiss() } }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(model.busy != nil || (duration == Settings.Rule.unsetTag && notify == nil))
            }
        }
        .padding(20)
        .frame(width: 480)
        .task {
            settings = await model.loadSettings()
            if let rule = settings?.rules.first(where: { $0.criteria == criteria }) {
                existing = true
                duration = rule.duration
                notify = rule.notify
            }
        }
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

/// Settings → Updates: the app updates itself with Sparkle (Updater). Applies right away, like
/// the agent's switches; not part of the config file.
struct UpdatesSection: View {
    @State private var updater = Updater.shared

    var body: some View {
        Section {
            Toggle("Check for updates every day", isOn: $updater.checksAutomatically)
                .disabled(!updater.isAvailable)
            LabeledContent {
                Button("Check Now") { updater.checkForUpdates() }
                    .disabled(!updater.isAvailable || !updater.canCheck)
            } label: {
                Text(verbatim: "sshvault \(updater.version)")
            }
        } header: {
            Text("Updates")
        } footer: {
            Group {
                if !updater.isAvailable {
                    Text("This build doesn’t update itself: it is a development build.")
                } else if let last = updater.lastCheck {
                    Text("Last checked \(last.formatted(date: .abbreviated, time: .shortened)). Updates are installed only with sshvault’s update signature. The agent restarts afterwards, and approvals start over. Installed with Homebrew? Updates come here too; brew upgrade leaves sshvault alone.")
                } else {
                    Text("Updates are installed only with sshvault’s update signature. The agent restarts afterwards, and approvals start over. Installed with Homebrew? Updates come here too; brew upgrade leaves sshvault alone.")
                }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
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

/// What the user sees of the agent: can something use a key right now without asking? Whether the
/// vault key is in memory does not answer that (every signature still needs an approval), so it is
/// only in the detail text (DESIGN.md, "What the app shows of the agent").
extension AgentLink {
    var symbol: String {
        switch self {
        case .connecting: return "ellipsis.circle"
        case .notRunning: return "lock.slash"
        case .running(let s) where s.safeMode: return "exclamationmark.lock"
        case .running(let s): return s.approvals > 0 ? "lock.open" : "lock"
        }
    }

    var tint: Color {
        switch self {
        case .running(let s) where s.safeMode: return .orange
        case .running(let s) where s.approvals > 0: return .green
        case .notRunning: return .red
        default: return .secondary
        }
    }

    var title: String {
        switch self {
        case .connecting: return String(localized: "Connecting…")
        case .notRunning: return String(localized: "Agent not running")
        case .running(let s) where s.safeMode: return String(localized: "Safe mode")
        case .running(let s) where s.approvals > 0:
            return s.approvals == 1 ? String(localized: "1 active approval") : String(localized: "\(s.approvals) active approvals")
        case .running: return String(localized: "Ready")
        }
    }

    /// One short line under the title.
    var subtitle: String {
        switch self {
        case .connecting: return String(localized: "Looking for the agent")
        case .notRunning: return String(localized: "Nothing gets signed")
        case .running(let s) where s.safeMode: return String(localized: "Asks for every signature")
        case .running(let s) where s.approvals > 0: return String(localized: "Without asking again")
        case .running: return String(localized: "Asks for Touch ID")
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

/// An entry of the activity in one short line for the menu bar extra: a login as "key → user@host",
/// anything else by its name. A menu is as wide as its longest item and ignores frames, so the
/// text itself is shortened (key names, hosts and the text of a rule can be long).
func menuText(_ l: LogLine) -> String {
    let limit = 48
    let login = l.result == "signed" || l.result == "denied"
    if login {
        let host = hostText(l)
        let target = shortened("\(l.key) → \(host.isEmpty ? "?" : host)", to: limit)
        return l.result == "signed" ? target : "\(resultTitle(l.result)): \(target)"
    }
    // The subject of until-lock-allowed is the rule: "match key K host H app A program P".
    // Key and host are single words there; the tool is in the activity.
    var subject = l.key
    let words = l.key.components(separatedBy: " ")
    if words.first == "match", !l.key.contains(", match ") {
        let parts = ["key", "host"].compactMap { name in words.firstIndex(of: name).flatMap { words.indices.contains($0 + 1) ? words[$0 + 1] : nil } }
        subject = parts.joined(separator: " → ")
    }
    guard !subject.isEmpty else { return resultTitle(l.result) }
    let text = "\(resultTitle(l.result)): \(subject)"
    return text.count <= limit ? text : text.prefix(limit - 1).trimmingCharacters(in: .whitespaces) + "…"
}

/// Cuts out the middle, so that the start and the end stay readable.
func shortened(_ s: String, to limit: Int) -> String {
    guard s.count > limit else { return s }
    let half = (limit - 1) / 2
    return s.prefix(limit - 1 - half) + "…" + s.suffix(half)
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

func parseTime(_ s: String) -> Date? { isoParser.date(from: s) }

func formatTime(_ s: String) -> String {
    guard let d = isoParser.date(from: s) else { return s }
    return d.formatted(date: .abbreviated, time: .shortened)
}
