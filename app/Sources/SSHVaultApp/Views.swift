import AppKit
import SwiftUI

// M6.1 prototype views: read-only. Editing (generate, import, hosts, settings) follows in M6.2.

struct KeysView: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Key.ID?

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
            .frame(minWidth: 380)
            if let key = model.keys.first(where: { $0.id == selection }) {
                KeyDetail(key: key).frame(minWidth: 260, idealWidth: 300)
            }
        }
        .overlay {
            if model.keys.isEmpty && !model.loading {
                ContentUnavailableView("No keys", systemImage: "key",
                                       description: Text(model.error ?? "Generate or import a key with the sshvault command."))
            }
        }
        .navigationTitle("Keys")
        .navigationSubtitle("\(model.keys.count) in the vault")
    }
}

struct KeyDetail: View {
    let key: Key

    var body: some View {
        Form {
            Section(key.name) {
                LabeledContent("Type", value: key.type)
                LabeledContent("Fingerprint") { Text(key.fingerprint).textSelection(.enabled).font(.system(.caption, design: .monospaced)) }
                LabeledContent("Hosts", value: hostsText(key))
                if let alias = key.alias { LabeledContent("Alias", value: alias) }
                if !key.comment.isEmpty && key.comment != key.name { LabeledContent("Comment", value: key.comment) }
                LabeledContent("Created", value: formatTime(key.created))
            }
            Section("Public key") {
                Text(key.publicKey).font(.system(.caption, design: .monospaced)).textSelection(.enabled).lineLimit(4)
                Button("Copy public key") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(key.publicKey, forType: .string)
                }
                Text("Read without unlocking the vault. For authorized_keys on a server use the verified key: sshvault pubkey \(key.name)")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }
}

struct ActivityView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Table(model.log) {
            TableColumn("Time") { Text(formatTime($0.line.time)) }.width(min: 120, ideal: 140)
            TableColumn("Result") { entry in
                Label(entry.line.result, systemImage: resultSymbol(entry.line.result))
                    .foregroundStyle(entry.line.result == "signed" ? Color.primary : Color.orange)
            }.width(min: 80, ideal: 100)
            TableColumn("Key") { Text($0.line.key) }
            TableColumn("Host") { Text(hostText($0.line)) }
            TableColumn("Program") { entry in
                Text([entry.line.program, entry.line.app].compactMap { $0 }.joined(separator: " – "))
                    .help(entry.line.chain)
            }
            TableColumn("Note") { Text($0.line.error ?? "").foregroundStyle(.secondary).help($0.line.error ?? "") }
        }
        .overlay {
            if model.log.isEmpty && !model.loading {
                ContentUnavailableView("No activity yet", systemImage: "list.bullet.rectangle",
                                       description: Text("Signatures, refusals and exports appear here."))
            }
        }
        .navigationTitle("Activity")
    }
}

/// Agent state at the bottom of the sidebar.
struct AgentStatusFooter: View {
    @Environment(AppModel.self) private var model

    var body: some View {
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
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .help(model.agent.detail)
        .accessibilityElement(children: .combine)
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
        case .connecting: return "Connecting…"
        case .notRunning: return "Agent not running"
        case .running(let s) where s.safeMode: return "Safe mode"
        case .running(let s): return s.unlocked ? "Unlocked" : "Locked"
        }
    }

    /// One short line under the title.
    var subtitle: String {
        switch self {
        case .connecting: return "Looking for the agent"
        case .notRunning: return "Nothing gets signed"
        case .running(let s) where s.safeMode: return "Asks for every signature"
        case .running(let s) where s.approvals > 0:
            return s.approvals == 1 ? "1 active approval" : "\(s.approvals) active approvals"
        case .running(let s): return s.unlocked ? "Until the screen locks" : "Asks for Touch ID"
        }
    }

    var detail: String {
        switch self {
        case .connecting: return "Connecting to the agent"
        case .notRunning: return "Start it with 'brew services start sshvault' (an agent older than v0.2 is not shown here)"
        case .running(let s):
            var parts = ["Agent \(s.version), pid \(s.pid)"]
            if s.safeMode { parts.append("lock watcher not running: nothing is remembered") }
            parts.append(s.unlocked ? "vault key in memory" : "vault key not in memory")
            if s.approvals > 0 { parts.append("\(s.approvals) active approvals") }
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
    var s = key.hosts.isEmpty ? "any host" : key.hosts.joined(separator: ", ")
    if let alias = key.alias { s += " (alias \(alias))" }
    return s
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
    default: return "square.and.arrow.up"
    }
}

private let isoParser = ISO8601DateFormatter()

func formatTime(_ s: String) -> String {
    guard let d = isoParser.date(from: s) else { return s }
    return d.formatted(date: .abbreviated, time: .shortened)
}
