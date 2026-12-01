import AppKit
import SwiftUI

// Sheets for changing keys (M6.2). Every change runs the bundled CLI, which unlocks the vault
// with Touch ID; passphrases go over a pipe (--passphrase-stdin), never argv or environment.

/// Comma or whitespace separated host list, as the CLI's --hosts.
func parseHostList(_ s: String) -> [String] {
    s.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init)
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

private struct HostFields: View {
    @Binding var hosts: String
    @Binding var alias: String

    var body: some View {
        TextField("Hosts", text: $hosts, prompt: Text("github.com, *.example.com"))
        Text("Empty: the key is offered to any host. Patterns like *.example.com and SHA256: host key fingerprints work.")
            .font(.caption).foregroundStyle(.secondary)
        TextField("Alias", text: $alias, prompt: Text("optional, e.g. github-work"))
        Text("An alias is a host name of its own for a second account on the same service: ssh git@github-work.")
            .font(.caption).foregroundStyle(.secondary)
    }
}

// MARK: - Generate

struct GenerateSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var type = "ed25519"
    @State private var hosts = ""
    @State private var alias = ""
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
                    HostFields(hosts: $hosts, alias: $alias)
                }
                .formStyle(.grouped)
                Text("The private key is created in memory and stored encrypted in the vault; it never exists as a file.")
                    .font(.caption).foregroundStyle(.secondary)
                SheetButtons(action: "Generate", enabled: !name.trimmingCharacters(in: .whitespaces).isEmpty) {
                    Task {
                        publicKey = await model.generate(name: name.trimmingCharacters(in: .whitespaces), type: type,
                                                         hosts: parseHostList(hosts), alias: alias.trimmingCharacters(in: .whitespaces))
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
    @State private var hosts = ""
    @State private var alias = ""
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
                HostFields(hosts: $hosts, alias: $alias)
                if needsPassphrase {
                    SecureField("Passphrase", text: $passphrase, prompt: Text("passphrase of the key file"))
                }
            }
            .formStyle(.grouped)
            Text(needsPassphrase ? LocalizedStringKey("The key file is encrypted. Enter its passphrase.")
                                 : LocalizedStringKey("The original file stays unchanged; delete it once everything runs through sshvault."))
                .font(.caption).foregroundStyle(needsPassphrase ? Color.orange : .secondary)
            SheetButtons(action: "Import", enabled: path != nil && (!needsPassphrase || !passphrase.isEmpty)) {
                guard let path else { return }
                Task {
                    let result = await model.importKey(path: path, name: name.trimmingCharacters(in: .whitespaces),
                                                       hosts: parseHostList(hosts), alias: alias.trimmingCharacters(in: .whitespaces),
                                                       passphrase: needsPassphrase ? passphrase : nil)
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
    @State private var hosts = ""
    @State private var alias = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Hosts of “\(key.name)”").font(.title2.weight(.semibold))
            Form { HostFields(hosts: $hosts, alias: $alias) }.formStyle(.grouped)
            Text("The agent offers the key only to these hosts, and ~/.ssh/sshvault/config is regenerated.")
                .font(.caption).foregroundStyle(.secondary)
            SheetButtons(action: "Save", enabled: true) {
                Task {
                    if await model.setHosts(name: key.name, hosts: parseHostList(hosts), alias: alias.trimmingCharacters(in: .whitespaces)) {
                        dismiss()
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 520)
        .onAppear {
            hosts = key.hosts.joined(separator: ", ")
            alias = key.alias ?? ""
        }
    }
}

func copy(_ s: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(s, forType: .string)
}
