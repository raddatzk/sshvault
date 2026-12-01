import LocalAuthentication
import Security
import ServiceManagement
import SwiftUI
import UserNotifications

// M6.0 spike checks (DESIGN.md, "Open questions for M6"). Each button answers one question and
// shows the raw result; nothing here is meant to stay.

let teamID = "MDQY93XVHF"
let bundleID = "me.raddatz.sshvault"

struct SpikeView: View {
    @State private var results: [String: String] = [:]

    var body: some View {
        Form {
            Section("Identity") {
                LabeledContent("Bundle", value: Bundle.main.bundleIdentifier ?? "–")
                LabeledContent("Signature", value: signingSummary())
            }
            Section("Keychain access group") {
                check("keychain", "Store and read an item in \(teamID).\(bundleID)") { keychainCheck() }
            }
            Section("Touch ID dialog") {
                check("la-app", "Dialog from the app itself") { await touchIDFromApp() }
                check("la-helper", "Dialog from the bundled helper") {
                    await runHelper(["prompt", "--reason", "test the Touch ID dialog of the bundled helper"])
                }
            }
            Section("Helper caller check") {
                check("caller", "Helper checks that its caller is signed by \(teamID)") {
                    await runHelper(["caller", "--team", teamID])
                }
            }
            Section("Notifications") {
                check("notify", "UNUserNotificationCenter from the bundle") { await notify() }
            }
            Section("Login item") {
                check("login-status", "SMAppService status (no change)") { loginStatus() }
                check("login-register", "Register as login item") {
                    do { try SMAppService.mainApp.register(); return "registered: \(loginStatus())" }
                    catch { return "error: \(error.localizedDescription)" }
                }
                check("login-unregister", "Unregister login item") {
                    do { try await SMAppService.mainApp.unregister(); return "unregistered: \(loginStatus())" }
                    catch { return "error: \(error.localizedDescription)" }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("M6.0 spike")
    }

    @ViewBuilder
    private func check(_ id: String, _ title: String, _ run: @escaping () async -> String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                Spacer()
                Button("Run") { Task { results[id] = "…"; results[id] = await run() } }
            }
            if let r = results[id] {
                Text(r).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

// MARK: - Checks

func keychainCheck() -> String {
    let group = "\(teamID).\(bundleID)"
    let base: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "\(bundleID).spike",
        kSecAttrAccount as String: "probe",
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrAccessGroup as String: group,
    ]
    SecItemDelete(base as CFDictionary)
    var add = base
    add[kSecValueData as String] = Data("ok".utf8)
    let s1 = SecItemAdd(add as CFDictionary, nil)
    guard s1 == errSecSuccess else { return "add failed: \(s1) \(message(s1))" }
    var query = base
    query[kSecReturnData as String] = true
    var out: CFTypeRef?
    let s2 = SecItemCopyMatching(query as CFDictionary, &out)
    SecItemDelete(base as CFDictionary)
    guard s2 == errSecSuccess else { return "read failed: \(s2) \(message(s2))" }
    return "ok: stored and read back in group \(group)"
}

func message(_ status: OSStatus) -> String {
    (SecCopyErrorMessageString(status, nil) as String?) ?? ""
}

func touchIDFromApp() async -> String {
    let ctx = LAContext()
    do {
        _ = try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                         localizedReason: "test the Touch ID dialog of the app")
        return "ok – check the name and icon shown in the dialog"
    } catch {
        return "error: \(error.localizedDescription)"
    }
}

func runHelper(_ args: [String]) async -> String {
    let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/sshvault-se.app/Contents/MacOS/sshvault-se")
    let p = Process()
    p.executableURL = helper
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do {
        try p.run()
    } catch {
        return "cannot start \(helper.path): \(error.localizedDescription)"
    }
    let data = await Task.detached { pipe.fileHandleForReading.readDataToEndOfFile() }.value
    p.waitUntilExit()
    return "exit \(p.terminationStatus): " + String(decoding: data, as: UTF8.self)
}

func notify() async -> String {
    let center = UNUserNotificationCenter.current()
    do {
        let granted = try await center.requestAuthorization(options: [.alert, .sound])
        guard granted else { return "not authorized (System Settings → Notifications)" }
        let content = UNMutableNotificationContent()
        content.title = "sshvault"
        content.body = "Spike notification from the app bundle"
        try await center.add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
        return "ok – check that it shows the app's name"
    } catch {
        return "error: \(error.localizedDescription)"
    }
}

let spikeAgent = SMAppService.agent(plistName: "\(bundleID).spike.plist")

func loginStatus() -> String { describe(SMAppService.mainApp.status) }

func describe(_ status: SMAppService.Status) -> String {
    switch status {
    case .notRegistered: return "notRegistered"
    case .enabled: return "enabled"
    case .requiresApproval: return "requiresApproval (System Settings → Login Items)"
    case .notFound: return "notFound"
    @unknown default: return "unknown"
    }
}

func signingSummary() -> String {
    var code: SecCode?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return "–" }
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return "–" }
    var info: CFDictionary?
    SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
    let d = (info as? [String: Any]) ?? [:]
    let team = d[kSecCodeInfoTeamIdentifier as String] as? String ?? "none (ad hoc)"
    return "team \(team)"
}

// MARK: - Headless

func runSpikeHeadless(_ name: String) -> Never {
    let sema = DispatchSemaphore(value: 0)
    var result = ""
    Task.detached {
        switch name {
        case "identity": result = "bundle \(Bundle.main.bundleIdentifier ?? "–"), \(signingSummary())"
        case "keychain": result = keychainCheck()
        case "caller": result = await runHelper(["caller", "--team", teamID])
        case "login-status": result = loginStatus()
        case "login-register":
            do { try SMAppService.mainApp.register(); result = "registered: \(loginStatus())" }
            catch { result = "error: \(error)" }
        case "login-unregister":
            do { try await SMAppService.mainApp.unregister(); result = "unregistered: \(loginStatus())" }
            catch { result = "error: \(error)" }
        case "agent-status": result = describe(spikeAgent.status)
        case "agent-register":
            do { try spikeAgent.register(); result = "registered: \(describe(spikeAgent.status))" }
            catch { result = "error: \(error) – status \(describe(spikeAgent.status))" }
        case "agent-unregister":
            do { try await spikeAgent.unregister(); result = "unregistered: \(describe(spikeAgent.status))" }
            catch { result = "error: \(error)" }
        default:
            result = "unknown spike check \(name) (identity, keychain, caller, login-status, login-register, login-unregister, agent-status, agent-register, agent-unregister)"
        }
        sema.signal()
    }
    sema.wait()
    print(result)
    exit(0)
}
