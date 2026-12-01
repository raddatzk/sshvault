import AppKit
import SwiftUI

// M6.3: setting up this Mac, devices, recovery, rotation and rebind in the app. Each flow is an
// interactive CLI command driven through --steps (StepSession); the comparison steps (pairing
// code, vault fingerprint) are shown large, side by side with what the other Mac shows.

// MARK: - Shared pieces

/// A code or fingerprint to compare with another Mac.
struct CompareValue: View {
    let value: String
    var body: some View {
        Text(value)
            .font(.system(size: 28, weight: .semibold, design: .monospaced))
            .textSelection(.enabled)
            .padding(.vertical, 10).padding(.horizontal, 16)
            .frame(maxWidth: .infinity)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 10))
    }
}

/// Footer of a step sheet: progress, error, and the closing button.
struct StepFooter: View {
    let session: StepSession
    var doneTitle: LocalizedStringKey = "Done"
    @Environment(\.dismiss) private var dismiss
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if case .failed(let message) = session.state {
                Label(message, systemImage: "xmark.octagon").foregroundStyle(.red)
            }
            HStack {
                if session.isRunning && session.pending == nil {
                    ProgressView().controlSize(.small)
                    if !session.waiting {
                        Text("Working… confirm with Touch ID if asked.").foregroundStyle(.secondary).font(.callout)
                    }
                }
                Spacer()
                if session.isRunning {
                    Button("Cancel", role: .cancel) { session.cancel(); dismiss() }.keyboardShortcut(.cancelAction)
                } else {
                    Button(doneTitle) {
                        Task { await model.refresh() }
                        dismiss()
                    }
                    .keyboardShortcut(.defaultAction)
                }
            }
        }
    }
}

/// Shows a new recovery passphrase once and has it typed back (recovery setup, rotate).
struct NewPassphraseSteps: View {
    let session: StepSession
    @State private var typed = ""

    var body: some View {
        if let pass = session.shown["recovery-passphrase"] {
            VStack(alignment: .leading, spacing: 10) {
                Text("Your new recovery passphrase. It is shown only now:").font(.headline)
                Text(pass)
                    .font(.system(.title3, design: .monospaced).weight(.medium))
                    .textSelection(.enabled)
                    .padding(12).frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
                Text("With it, a new Mac gets to all keys without a paired device. Write it down and keep it where you will find it in an emergency and nobody else will: paper in a safe, or Apple Passwords. Not in the same iCloud account as the vault if you want to guard against a compromised Apple Account.")
                    .font(.callout).foregroundStyle(.secondary)
                if session.pending?.kind == "recovery-passphrase-repeat" {
                    SecureField("Type it back to confirm", text: $typed)
                        .onSubmit(send)
                    HStack {
                        Spacer()
                        Button("Confirm", action: send).disabled(typed.isEmpty).keyboardShortcut(.defaultAction)
                    }
                }
            }
        }
    }

    private func send() {
        session.answer(typed)
        typed = ""
    }
}

// MARK: - Setup (this Mac is not bound yet)

enum SetupFlow: Identifiable {
    case pair, recover
    var id: Self { self }
}

struct SetupView: View {
    @Environment(AppModel.self) private var model
    @State private var flow: SetupFlow?
    @State private var confirmNew = false

    var body: some View {
        let vaultExists = model.status?.vaultExists ?? false
        ScrollView {
        VStack(spacing: 24) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 96, height: 96)
            VStack(spacing: 6) {
                Text("Set up sshvault on this Mac").font(.title.weight(.semibold))
                Text("Your keys live encrypted in iCloud Drive. Each Mac gets its own device key in the Secure Enclave and needs Touch ID to use them.")
                    .multilineTextAlignment(.center).foregroundStyle(.secondary).frame(maxWidth: 460)
                    .fixedSize(horizontal: false, vertical: true)
            }
            VStack(spacing: 12) {
                SetupChoice(symbol: "laptopcomputer.and.arrow.down", title: "Join from another Mac",
                            text: "A Mac that already uses sshvault approves this one. You compare a code on both.") { flow = .pair }
                    .disabled(!vaultExists)
                SetupChoice(symbol: "lifepreserver", title: "Use the recovery passphrase",
                            text: "When no other Mac is at hand.") { flow = .recover }
                    .disabled(!vaultExists)
                SetupChoice(symbol: "plus.circle", title: "Create a new vault",
                            text: vaultExists ? "There already is a vault in iCloud Drive. Join it instead." : "For your first Mac.") {
                    confirmNew = true
                }
                .disabled(vaultExists)
            }
            .frame(maxWidth: 460)
            if !vaultExists {
                Text("No vault found in iCloud Drive yet. If you already use sshvault on another Mac, wait until iCloud Drive has synced.")
                    .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 460)
            }
        }
        .padding(40)
        .frame(maxWidth: .infinity)
        }
        .sheet(item: $flow) { f in
            switch f {
            case .pair: PairSheet()
            case .recover: RecoverSheet()
            }
        }
        .confirmationDialog("Create a new vault?", isPresented: $confirmNew) {
            Button("Create Vault") { Task { await model.createVault() } }
        } message: {
            Text("Creates this Mac's device key and a new, empty vault in iCloud Drive. Set up a recovery passphrase afterwards.")
        }
        .navigationTitle("sshvault")
    }
}

private struct SetupChoice: View {
    let symbol: String
    let title: LocalizedStringKey
    let text: LocalizedStringKey
    let action: () -> Void
    @Environment(\.isEnabled) private var enabled

    var body: some View {
        Button(action: action) {
            HStack(spacing: 14) {
                Image(systemName: symbol).font(.title2).frame(width: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.headline)
                    Text(text).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
            }
            .padding(14)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background(.quaternary.opacity(enabled ? 1 : 0.4), in: RoundedRectangle(cornerRadius: 10))
        .opacity(enabled ? 1 : 0.5)
    }
}

/// New Mac: pairing request, wait for approval, compare the fingerprint.
struct PairSheet: View {
    @State private var session = StepSession(["pair"])

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Join from another Mac").font(.title2.weight(.semibold))
            if let code = session.shown["pairing-code"], session.shown["fingerprint"] == nil {
                Text("On a Mac that already uses sshvault, open sshvault → Devices and approve “\(session.shown["device"] ?? "")”. Compare this pairing code:")
                CompareValue(value: code)
                if session.waiting {
                    Label("Waiting for the approval. iCloud may take a minute to sync.", systemImage: "hourglass")
                        .foregroundStyle(.secondary)
                }
            }
            if let fp = session.shown["fingerprint"] {
                if case .finished = session.state {
                    Label("This Mac is paired. It can now use all keys in the vault.", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                } else {
                    Text("Approved. The other Mac shows a vault fingerprint. Does it show exactly this one?")
                    CompareValue(value: fp)
                    if session.pending?.kind == "fingerprint" {
                        HStack {
                            Button("No, it differs", role: .destructive) { session.confirm(false) }
                            Spacer()
                            Button("Yes, the same") { session.confirm(true) }.keyboardShortcut(.defaultAction)
                        }
                    }
                }
            }
            if case .failed = session.state {} else if session.shown.isEmpty {
                ProgressView()
            }
            StepFooter(session: session)
        }
        .padding(24)
        .frame(width: 520)
        .interactiveDismissDisabled(session.isRunning)
        .task { session.start() }
    }
}

/// New Mac without another one: recovery passphrase.
struct RecoverSheet: View {
    @State private var session = StepSession(["recover"])
    @State private var passphrase = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Use the recovery passphrase").font(.title2.weight(.semibold))
            if session.pending?.kind == "recovery-passphrase" {
                Text("Enter the recovery passphrase you saved when you set up recovery. Upper and lower case and dashes do not matter.")
                SecureField("Recovery passphrase", text: $passphrase).onSubmit(send)
                HStack { Spacer(); Button("Continue", action: send).disabled(passphrase.isEmpty).keyboardShortcut(.defaultAction) }
            }
            if session.waiting {
                Label("Checking the passphrase. This takes a moment.", systemImage: "hourglass").foregroundStyle(.secondary)
            }
            if case .finished(let fp) = session.state {
                Label("This Mac is set up. Vault fingerprint: \(fp)", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
            }
            StepFooter(session: session)
        }
        .padding(24)
        .frame(width: 520)
        .interactiveDismissDisabled(session.isRunning)
        .task { session.start() }
    }

    private func send() {
        session.answer(passphrase)
        passphrase = ""
    }
}

// MARK: - Devices

enum DeviceSheet: Identifiable {
    case approve(PairingRequestInfo), rebind
    var id: String {
        switch self {
        case .approve(let r): return "approve-" + r.id
        case .rebind: return "rebind"
        }
    }
}

struct DevicesView: View {
    @Environment(AppModel.self) private var model
    @State private var sheet: DeviceSheet?
    @State private var removing: Device?

    var body: some View {
        Form {
            if let reqs = model.status?.pairingRequests, !reqs.isEmpty {
                Section {
                    ForEach(reqs) { r in
                        HStack {
                            Image(systemName: "laptopcomputer.and.arrow.down").foregroundStyle(.orange)
                            VStack(alignment: .leading) {
                                Text(r.name).font(.headline)
                                Text("Requested \(formatTime(r.created))").font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Approve…") { sheet = .approve(r) }
                        }
                    }
                } header: {
                    Text("Waiting to join")
                } footer: {
                    Text("Approve only a Mac you are setting up right now.").font(.caption).foregroundStyle(.secondary)
                }
            }
            Section("Macs with access") {
                ForEach(model.status?.devices ?? []) { d in
                    HStack {
                        Image(systemName: d.this ? "laptopcomputer" : "desktopcomputer")
                        VStack(alignment: .leading) {
                            Text(d.name).font(.headline)
                            Text(d.this ? String(localized: "This Mac") : String(localized: "Added \(formatTime(d.added ?? ""))"))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if !d.this {
                            Button("Remove…", role: .destructive) { removing = d }
                        }
                    }
                }
            }
            Section {
                LabeledContent("Vault fingerprint", value: model.status?.binding ?? "")
                Button("Check after a rotation…") { sheet = .rebind }
            } header: {
                Text("This Mac")
            } footer: {
                Text("After the vault key was rotated on another Mac, confirm the new fingerprint here.").font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .sheet(item: $sheet) { s in
            switch s {
            case .approve(let r): ApproveSheet(request: r)
            case .rebind: RebindSheet()
            }
        }
        .confirmationDialog("Remove “\(removing?.name ?? "")”?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { d in
            Button("Remove", role: .destructive) { Task { await model.removeDevice(d) } }
        } message: { _ in
            Text("That Mac can no longer open the vault. If it was lost or stolen while unlocked, also rotate the vault key (Recovery) and replace the SSH keys it could have used.")
        }
        .navigationTitle("Devices")
    }
}

struct ApproveSheet: View {
    let request: PairingRequestInfo
    @State private var session: StepSession

    init(request: PairingRequestInfo) {
        self.request = request
        _session = State(initialValue: StepSession(["pair", "approve", "--", request.id]))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Approve “\(request.name)”").font(.title2.weight(.semibold))
            if let fp = session.shown["fingerprint"] {
                Label("Approved.", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                Text("The new Mac now asks you to compare this vault fingerprint:")
                CompareValue(value: fp)
            } else if let step = session.pending, step.kind == "pairing-code", let code = step.value {
                // The code the CLI computed from the request it is about to approve, not the one
                // from the earlier list (review after M6: the request may have changed meanwhile).
                Text("The new Mac shows a pairing code. Approve only if it is exactly this one:")
                CompareValue(value: code)
                if code != request.code {
                    Label("The request changed since the list was read. Compare carefully.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                HStack {
                    Button("No, it differs", role: .destructive) { session.confirm(false) }
                    Spacer()
                    Button("Yes, approve") { session.confirm(true) }.keyboardShortcut(.defaultAction)
                }
            } else if session.isRunning {
                Text("Reading the request…").foregroundStyle(.secondary)
            }
            StepFooter(session: session)
        }
        .padding(24)
        .frame(width: 520)
        .interactiveDismissDisabled(session.isRunning)
        .task { session.start() }
    }
}

struct RebindSheet: View {
    @State private var session = StepSession(["rebind"])

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Check after a rotation").font(.title2.weight(.semibold))
            switch session.state {
            case .finished(let fp):
                if session.shown["previous-fingerprint"] == nil {
                    Label("The vault key was not rotated. Fingerprint: \(fp)", systemImage: "checkmark.circle").foregroundStyle(.secondary)
                } else {
                    Label("This Mac accepts the new vault key.", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                }
            default:
                if let step = session.pending, step.kind == "fingerprint", let now = step.value {
                    Text("The vault key was rotated on another Mac. Does that Mac show exactly this new fingerprint?")
                    CompareValue(value: now)
                    if let old = session.shown["previous-fingerprint"] {
                        Text("Before: \(old)").font(.caption).foregroundStyle(.secondary)
                    }
                    HStack {
                        Button("No, it differs", role: .destructive) { session.confirm(false) }
                        Spacer()
                        Button("Yes, the same") { session.confirm(true) }.keyboardShortcut(.defaultAction)
                    }
                }
            }
            StepFooter(session: session)
        }
        .padding(24)
        .frame(width: 520)
        .interactiveDismissDisabled(session.isRunning)
        .task { session.start() }
    }
}

// MARK: - Recovery

enum RecoverySheet: Identifiable {
    case setup(replace: Bool), rotate
    var id: String {
        switch self {
        case .setup: return "setup"
        case .rotate: return "rotate"
        }
    }
}

struct RecoveryView: View {
    @Environment(AppModel.self) private var model
    @State private var sheet: RecoverySheet?
    @State private var confirmRotate = false

    var body: some View {
        let hasRecovery = model.status?.recovery ?? false
        Form {
            Section {
                HStack(spacing: 12) {
                    Image(systemName: hasRecovery ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                        .font(.title).foregroundStyle(hasRecovery ? .green : .orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(hasRecovery ? "Recovery passphrase set up" : "No recovery passphrase").font(.headline)
                        Text(hasRecovery ? "A new Mac can join with it when no other Mac is at hand."
                                         : "If you lose access to all your Macs, the keys in the vault are lost.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
                Button(hasRecovery ? "Replace Passphrase…" : "Set Up…") { sheet = .setup(replace: hasRecovery) }
            } header: {
                Text("Recovery passphrase")
            }
            Section {
                Text("After a Mac was lost or stolen: remove it under Devices, then rotate. All keys are re-encrypted under a new vault key; the other Macs confirm the new fingerprint, and you get a new recovery passphrase.")
                    .font(.callout).foregroundStyle(.secondary)
                Button("Rotate Vault Key…") { confirmRotate = true }
            } header: {
                Text("Vault key")
            }
        }
        .formStyle(.grouped)
        .sheet(item: $sheet) { s in
            switch s {
            case .setup(let replace): RecoverySetupSheet(replace: replace)
            case .rotate: RotateSheet()
            }
        }
        .confirmationDialog("Rotate the vault key?", isPresented: $confirmRotate) {
            Button("Rotate") { sheet = .rotate }
        } message: {
            Text("Every other Mac then has to confirm the new fingerprint (Devices → Check after a rotation). A backup of the previous state stays on this Mac.")
        }
        .navigationTitle("Recovery")
    }
}

struct RecoverySetupSheet: View {
    let replace: Bool
    @State private var session: StepSession

    init(replace: Bool) {
        self.replace = replace
        _session = State(initialValue: StepSession(replace ? ["recovery", "setup", "--replace"] : ["recovery", "setup"]))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(replace ? "Replace the recovery passphrase" : "Set up recovery").font(.title2.weight(.semibold))
            if case .finished = session.state {
                Label("Recovery is set up.", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                if replace {
                    Text("Destroy the previous passphrase; only the new one is valid now.").foregroundStyle(.secondary)
                }
            } else {
                NewPassphraseSteps(session: session)
            }
            StepFooter(session: session)
        }
        .padding(24)
        .frame(width: 560)
        .interactiveDismissDisabled(session.isRunning)
        .task { session.start() }
    }
}

struct RotateSheet: View {
    @State private var session = StepSession(["rotate"])

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Rotate the vault key").font(.title2.weight(.semibold))
            if case .finished(let fp) = session.state {
                Label("Vault key rotated.", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                Text("On every other Mac: sshvault → Devices → Check after a rotation, and compare this fingerprint:")
                CompareValue(value: fp)
                if session.shown["recovery-passphrase"] != nil {
                    Text("Destroy the old recovery passphrase; only the new one is valid now.").foregroundStyle(.secondary)
                }
            } else {
                NewPassphraseSteps(session: session)
            }
            StepFooter(session: session)
        }
        .padding(24)
        .frame(width: 560)
        .interactiveDismissDisabled(session.isRunning)
        .task { session.start() }
    }
}
