import AppKit
import SwiftUI

// Sheets for changing keys (M6.2). Every change runs the bundled CLI, which unlocks the vault
// with Touch ID; passphrases go over a pipe (--passphrase-stdin), never argv or environment.

/// One row of a key's host list: a host (pattern or SHA256: fingerprint) and an optional alias.
struct HostEntry: Identifiable, Equatable {
    let id = UUID()
    var host = ""
    var alias = ""

    var trimmedHost: String { host.trimmingCharacters(in: .whitespaces) }
    /// The alias field holds several aliases, separated by commas or spaces.
    var aliasList: [String] { alias.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init) }
    /// Only a concrete host name can have an alias (it becomes the alias's HostName).
    var canHaveAlias: Bool { !trimmedHost.contains("*") && !trimmedHost.contains("?") && !trimmedHost.hasPrefix("SHA256:") }

    static func list(for key: Key) -> [HostEntry] {
        key.hosts.map { HostEntry(host: $0, alias: key.aliases(of: $0).joined(separator: ", ")) }
    }
}

extension [HostEntry] {
    var hostNames: [String] { map(\.trimmedHost).filter { !$0.isEmpty } }
    /// HOST=ALIAS for the CLI's --alias, one pair per alias.
    var aliasPairs: [String] {
        filter { !$0.trimmedHost.isEmpty && $0.canHaveAlias }
            .flatMap { e in e.aliasList.map { "\(e.trimmedHost)=\($0)" } }
    }
}

private struct SheetButtons: View {
    let action: LocalizedStringKey
    let enabled: Bool
    let run: () -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack {
            if let busy = model.busy {
                ProgressView().controlSize(.small)
                Text(busy).foregroundStyle(.secondary).font(.callout)
            }
            Spacer()
            Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            Button(action, action: run).keyboardShortcut(.defaultAction).disabled(!enabled || model.busy != nil)
        }
    }
}

/// The host list of a key: one row per host with an optional alias.
private struct HostFields: View {
    @Binding var entries: [HostEntry]

    var body: some View {
        Section {
            ForEach($entries) { $entry in
                HStack(spacing: 8) {
                    TextField("Host", text: $entry.host, prompt: Text(verbatim: "github.com"))
                        .labelsHidden()
                    TextField("Aliases", text: $entry.alias, prompt: Text("Aliases (optional)"))
                        .labelsHidden()
                        .disabled(!entry.canHaveAlias)
                        .frame(width: 150)
                    Button {
                        entries.removeAll { $0.id == entry.id }
                    } label: {
                        Image(systemName: "minus.circle")
                    }
                    .buttonStyle(.borderless)
                    .help("Remove this host")
                }
            }
            Button("Add Host", systemImage: "plus") { entries.append(HostEntry()) }
                .buttonStyle(.borderless)
        } header: {
            Text("Hosts")
        } footer: {
            Text("No hosts: the key is offered to any host. Patterns like *.example.com and SHA256: host key fingerprints work. An alias is a name of its own for a host (ssh cloud, or git@github-work for a second account), several separated by commas; a host with aliases is selected only through them.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

// MARK: - Generate

struct GenerateSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var type = "ed25519"
    @State private var hosts: [HostEntry] = []
    @State private var publicKey: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(publicKey == nil ? LocalizedStringKey("Generate Key") : LocalizedStringKey("Key generated")).font(.title2.weight(.semibold))
            if let publicKey {
                Text("Add the public key to the service or to authorized_keys on the server.")
                Text(publicKey).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
                HStack {
                    Spacer()
                    Button("Copy public key") { copy(publicKey) }
                    Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
                }
            } else {
                Form {
                    TextField("Name", text: $name, prompt: Text("e.g. github"))
                    Picker("Type", selection: $type) {
                        Text("ed25519 (recommended)").tag("ed25519")
                        Text("ECDSA P-256").tag("ecdsa")
                    }
                    HostFields(entries: $hosts)
                }
                .formStyle(.grouped)
                Text("The private key is created in memory and stored encrypted in the vault; it never exists as a file.")
                    .font(.caption).foregroundStyle(.secondary)
                SheetButtons(action: "Generate", enabled: !name.trimmingCharacters(in: .whitespaces).isEmpty) {
                    Task {
                        publicKey = await model.generate(name: name.trimmingCharacters(in: .whitespaces), type: type, hosts: hosts)
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 520)
    }
}

// MARK: - Import

struct ImportSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var path: String?
    @State private var name = ""
    @State private var hosts: [HostEntry] = []
    @State private var passphrase = ""
    @State private var needsPassphrase = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Import Key").font(.title2.weight(.semibold))
            Form {
                LabeledContent("Key file") {
                    HStack {
                        Text(path.map { ($0 as NSString).abbreviatingWithTildeInPath } ?? String(localized: "none chosen"))
                            .foregroundStyle(path == nil ? .secondary : .primary)
                            .lineLimit(1).truncationMode(.middle)
                        Button("Choose…", action: choose)
                    }
                }
                TextField("Name", text: $name, prompt: Text("default: the key's comment"))
                if needsPassphrase {
                    SecureField("Passphrase", text: $passphrase, prompt: Text("passphrase of the key file"))
                }
                HostFields(entries: $hosts)
            }
            .formStyle(.grouped)
            Text(needsPassphrase ? LocalizedStringKey("The key file is encrypted. Enter its passphrase.")
                                 : LocalizedStringKey("The original file stays unchanged; delete it once everything runs through sshvault."))
                .font(.caption).foregroundStyle(needsPassphrase ? Color.orange : .secondary)
            SheetButtons(action: "Import", enabled: path != nil && (!needsPassphrase || !passphrase.isEmpty)) {
                guard let path else { return }
                Task {
                    let result = await model.importKey(path: path, name: name.trimmingCharacters(in: .whitespaces),
                                                       hosts: hosts, passphrase: needsPassphrase ? passphrase : nil)
                    passphrase = ""
                    switch result {
                    case .done: dismiss()
                    case .needsPassphrase: needsPassphrase = true
                    case .failed: break
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 520)
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.message = String(localized: "Choose an OpenSSH private key (not the .pub file)")
        panel.showsHiddenFiles = true
        panel.directoryURL = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".ssh")
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            path = url.path
            needsPassphrase = false
        }
    }
}

// MARK: - Export

struct ExportSheet: View {
    let key: Key
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var encrypt = true
    @State private var passphrase = ""
    @State private var repeated = ""

    private var valid: Bool { !encrypt || (!passphrase.isEmpty && passphrase == repeated) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Export “\(key.name)”").font(.title2.weight(.semibold))
            Text("Writes the private key to a new file in OpenSSH format. The export is logged and shown as a notification.")
                .foregroundStyle(.secondary)
            Form {
                Toggle("Protect the file with a passphrase", isOn: $encrypt)
                if encrypt {
                    SecureField("Passphrase", text: $passphrase)
                    SecureField("Repeat", text: $repeated)
                    if !repeated.isEmpty && passphrase != repeated {
                        Text("The passphrases do not match.").font(.caption).foregroundStyle(.red)
                    }
                } else {
                    Label("The file will hold the plain private key. SSDs, snapshots and backups may keep copies even after deleting it.",
                          systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange).font(.callout)
                }
            }
            .formStyle(.grouped)
            SheetButtons(action: "Export…", enabled: valid) {
                let panel = NSSavePanel()
                panel.nameFieldStringValue = key.name.replacingOccurrences(of: "/", with: "-") + "_key"
                panel.message = String(localized: "The file must not exist yet.")
                guard panel.runModal() == .OK, let url = panel.url else { return }
                if FileManager.default.fileExists(atPath: url.path) {
                    model.actionError = String(localized: "\(url.lastPathComponent) already exists. Choose a new file name; sshvault never overwrites a file.")
                    return
                }
                let pass = encrypt ? passphrase : ""
                Task {
                    if await model.export(name: key.name, to: url.path, passphrase: pass) {
                        passphrase = ""; repeated = ""
                        dismiss()
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 520)
    }
}

// MARK: - Hosts of a key

struct EditHostsSheet: View {
    let key: Key
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var hosts: [HostEntry] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Hosts of “\(key.name)”").font(.title2.weight(.semibold))
            Form { HostFields(entries: $hosts) }.formStyle(.grouped)
            Text("The agent offers the key only to these hosts, and ~/.ssh/sshvault/config is regenerated.")
                .font(.caption).foregroundStyle(.secondary)
            SheetButtons(action: "Save", enabled: true) {
                Task {
                    if await model.setHosts(name: key.name, hosts: hosts) {
                        dismiss()
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 520)
        .onAppear {
            hosts = HostEntry.list(for: key)
            if hosts.isEmpty { hosts = [HostEntry()] }
        }
    }
}

// MARK: - Rename

struct RenameSheet: View {
    let key: Key
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""

    private var newName: String { name.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Rename “\(key.name)”").font(.title2.weight(.semibold))
            Form { TextField("Name", text: $name) }.formStyle(.grouped)
            Text("The key, its comment and its hosts stay. Approvals on this Mac follow the new name; on other Macs they keep the old one.")
                .font(.caption).foregroundStyle(.secondary)
            SheetButtons(action: "Rename", enabled: !newName.isEmpty && newName != key.name) {
                Task {
                    if await model.rename(name: key.name, to: newName) {
                        dismiss()
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 520)
        .onAppear { name = key.name }
    }
}

func copy(_ s: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(s, forType: .string)
}
