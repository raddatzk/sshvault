// sshvault-se – Swift helper for the Secure Enclave and Touch ID (DESIGN.md).
//
// The device key is a CryptoKit `dataRepresentation` (usable only with this Mac's Secure
// Enclave). Ad-hoc builds keep it in a file (M0); the team-signed helper in the app bundle keeps
// it in the data protection keychain and serves only sshvault itself (M6.4, Hardening.swift).
//
// Every output is one JSON line on stdout; exit code 0 = ok, 1 = error, 2 = usage error.

import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import SECore
import UserNotifications

// MARK: - Output

/// Answers go back over the request channel (fd 3) when there is one, else to stdout.
func emit(_ object: [String: Any]) {
    var data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    data.append(Data("\n".utf8))
    if let fd = request.channel {
        data.withUnsafeBytes { buf in
            var off = 0
            while off < buf.count {
                let n = write(fd, buf.baseAddress! + off, buf.count - off)
                if n <= 0 { break }
                off += n
            }
        }
    } else {
        FileHandle.standardOutput.write(data)
    }
}

func errorInfo(_ error: Error) -> [String: Any] {
    let ns = error as NSError
    var info: [String: Any] = ["error": String(describing: error), "domain": ns.domain, "code": ns.code]
    if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError {
        info["underlying"] = "\(underlying.domain) \(underlying.code): \(underlying.localizedDescription)"
    }
    return info
}

func fail(_ error: Error, _ extra: [String: Any] = [:]) -> Never {
    emit(["ok": false].merging(errorInfo(error)) { a, _ in a }.merging(extra) { a, _ in a })
    exit(1)
}

func usage(_ message: String? = nil) -> Never {
    if let message { FileHandle.standardError.write(Data("Error: \(message)\n".utf8)) }
    FileHandle.standardError.write(Data("""
    sshvault-se – Secure Enclave helper (M0 spike)

      info                                   Secure Enclave / Touch ID available?
      keygen  --key PATH [--store S] [--policy P] [--force]
                                             create the device key; writes it (PATH or the keychain)
                                             and PATH.pub
      pubkey  --key PATH [--store S]         print the public key (without Touch ID)
      wrap    (--pub PATH | --pub-b64 B64) [--in FILE] [--out FILE]
                                             wrap for the public key (ECIES)
      unwrap  --key PATH [--store S] [--in FILE] [--reason TEXT] [--preauth]
                                             unwrap; triggers Touch ID depending on the policy
      Without --in: input as Base64 on stdin. Without --out: result as Base64 in the JSON
      ("blob" or "plaintext"). This is how the Go part talks to the helper.
      prompt  --reason TEXT                  only show the Touch ID dialog
      caller [--team ID]                     show (and check) the code signature of the calling process
      keychain                               is the keychain usable (signed app with the entitlement)?
      migrate --key PATH --store S           move the device key file into the keychain
      delete-key --key PATH [--store S]      remove the device key (sshvault reset)
      verify-token --token B64               is the process with this audit token the sshvault app or CLI?
      download --path PATH                   ask iCloud Drive for the current version of a file
                                             (nothing outside iCloud Drive)
      notify --text T [--title T] [--remove-after SECONDS] [--actions JSON]
                                             show a notification as sshvault (helper inside the app
                                             bundle only); asks macOS for permission the first time.
                                             --actions [{"id":…,"title":…}] adds buttons (needs
                                             --remove-after); a click is reported as a second line
                                             {"action":ID}

      --store keychain:ACCOUNT keeps the key blob in the keychain instead of the file PATH.
      A team-signed helper takes requests only over fd 3, a socket whose peer is the sshvault app
      or CLI of the same team (checked by audit token): {"args":[…],"stdin":"…"}, answer on fd 3.
      watch                                  report lock/sleep as JSON lines until stdin closes
      selftest --dir DIR [--policy P] [--reason TEXT] [--preauth]
                                             on the first run, wrap key + 32 bytes,
                                             afterwards (also after a reboot) unwrap and compare

      Policy P: presence (default, .userPresence: Touch ID or the Mac password) | none (tests)
      --preauth: first LAContext.evaluatePolicy, then use the same context for the Secure Enclave
                 (checks whether steps 4 and 5 from DESIGN.md get by with a single prompt)

    """.utf8))
    exit(2)
}

// MARK: - Arguments

// M6.4 (review after M6): sshvault starts the helper with one end of a socketpair as fd 3 and
// sends the request over it: {"args":[…],"stdin":"…"}; the answer goes back the same way. The
// helper checks the audit token of that socket's peer (Hardening.swift). Without fd 3 the request
// comes from argv/stdin (ad-hoc builds, `watch`, `info`).
let request = Request.read()
var args = request.args
guard let command = args.first else { usage() }
args.removeFirst()

var options: [String: String] = [:]
var flags: Set<String> = []
let flagNames: Set<String> = ["--force", "--preauth"]
var i = 0
while i < args.count {
    let name = args[i]
    guard name.hasPrefix("--") else { usage("unexpected argument \(name)") }
    if flagNames.contains(name) {
        flags.insert(name)
        i += 1
    } else {
        guard i + 1 < args.count else { usage("\(name) needs a value") }
        options[name] = args[i + 1]
        i += 2
    }
}

func required(_ name: String) -> String {
    guard let value = options[name] else { usage("\(name) is missing") }
    return value
}

func url(_ path: String) -> URL { URL(fileURLWithPath: (path as NSString).expandingTildeInPath) }

func read(_ path: String) -> Data {
    do { return try Data(contentsOf: url(path)) } catch { fail(error, ["path": path]) }
}

func readStdinBase64() -> Data {
    let raw = request.stdin ?? FileHandle.standardInput.readDataToEndOfFile()
    let text = String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard let data = Data(base64Encoded: text) else { usage("stdin does not contain Base64") }
    return data
}

/// Run loop for notifications; synchronous, because RunLoop.run() must not run from an async context.
func runMainLoopForever() -> Never {
    while true { RunLoop.main.run() }
}

/// notify --actions: the buttons, in order.
func notificationActions() -> [UNNotificationAction] {
    guard let json = options["--actions"] else { return [] }
    struct Action: Decodable { var id: String; var title: String }
    guard let list = try? JSONDecoder().decode([Action].self, from: Data(json.utf8)) else {
        usage("--actions is not a JSON list of id and title")
    }
    return list.map { UNNotificationAction(identifier: $0.id, title: $0.title) }
}

/// Reports the click on a button of our notification and ends the helper.
final class ClickReporter: NSObject, UNUserNotificationCenterDelegate {
    let notification: String
    init(notification: String) { self.notification = notification }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler done: @escaping () -> Void) {
        defer { done() }
        guard response.notification.request.identifier == notification else { return }
        let action = response.actionIdentifier
        // A click on the notification itself or closing it approves nothing.
        if action != UNNotificationDefaultActionIdentifier, action != UNNotificationDismissActionIdentifier {
            emit(["action": action])
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { exit(0) }
    }
}

enum Policy: String { case presence, none }

func policyOption() -> Policy {
    let raw = options["--policy"] ?? "presence"
    guard let policy = Policy(rawValue: raw) else { usage("unknown policy \(raw)") }
    return policy
}

// MARK: - Secure Enclave

func generateKey(policy: Policy) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
    var accessFlags: SecAccessControlCreateFlags = [.privateKeyUsage]
    switch policy {
    case .presence: accessFlags.insert(.userPresence)
    case .none: break
    }
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, accessFlags, &error)
    else { throw SEError.security("SecAccessControlCreateWithFlags", error?.takeRetainedValue()) }
    return try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl: access)
}

func writeKey(_ key: SecureEnclave.P256.KeyAgreement.PrivateKey, to path: String, store: KeyStore? = nil) throws -> String {
    try (store ?? .file(path)).write(key.dataRepresentation)
    let pub = key.publicKey.x963Representation.base64EncodedString()
    try Files.writePrivate(Data((pub + "\n").utf8), to: url(path + ".pub"))
    return pub
}

func readPublicKey(_ path: String) -> Data {
    let text = String(decoding: read(path), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard let data = Data(base64Encoded: text) else { usage("\(path) does not contain Base64") }
    return data
}

func makeContext(reason: String?) -> LAContext {
    let context = LAContext()
    if let reason { context.localizedReason = reason }
    return context
}

/// Asks for Touch ID or the Mac password (DESIGN.md, "Touch ID or password"): also with the lid
/// closed and on Macs without Touch ID. Runs async so that the process's run loop can serve the dialog.
func evaluate(_ context: LAContext, reason: String) async throws {
    _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
}

struct UnwrapResult { let plaintext: Data; let millis: Int; let preauthMillis: Int? }

func keyStore() -> KeyStore {
    do { return try KeyStore(store: options["--store"], keyPath: required("--key")) } catch { usage("\(error)") }
}

func unwrap(keyPath: String, blob: Data, reason: String, preauth: Bool, store: KeyStore? = nil) async throws -> UnwrapResult {
    let context = makeContext(reason: reason)
    var preauthMillis: Int?
    if preauth {
        let start = Date()
        try await evaluate(context, reason: reason)
        preauthMillis = Int(Date().timeIntervalSince(start) * 1000)
    }
    let start = Date()
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: try (store ?? .file(keyPath)).read(), authenticationContext: context)
    let plaintext = try ECIES.unwrap(blob) { try key.sharedSecretFromKeyAgreement(with: $0) }
    return UnwrapResult(
        plaintext: plaintext, millis: Int(Date().timeIntervalSince(start) * 1000), preauthMillis: preauthMillis)
}

/// How was the process started? Shows in the log that the run really came from launchd.
func processInfo() -> [String: Any] {
    let env = ProcessInfo.processInfo.environment
    var info: [String: Any] = [
        "pid": Int(getpid()),
        "ppid": Int(getppid()),
        "uid": Int(getuid()),
        "bootTime": systemBootTime(),
    ]
    if let label = env["XPC_SERVICE_NAME"], label != "0" { info["launchdLabel"] = label }
    info["executable"] = CommandLine.arguments[0]
    return info
}

// MARK: - Commands

let defaultReason = "unlock the vault key"

switch command {
case "info":
    let context = LAContext()
    var laError: NSError?
    let biometry = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &laError)
    var out: [String: Any] = [
        "ok": true,
        "secureEnclave": SecureEnclave.isAvailable,
        "biometry": biometry,
        "biometryType": context.biometryType == .touchID ? "touchID" : String(describing: context.biometryType.rawValue),
    ]
    if let laError { out["biometryError"] = "\(laError.domain) \(laError.code): \(laError.localizedDescription)" }
    emit(out.merging(processInfo()) { a, _ in a })

case "keygen":
    requireTrustedCaller()
    let path = required("--key")
    let store = keyStore()
    if store.exists() {
        guard flags.contains("--force") else { usage("the device key already exists (--force to overwrite)") }
        try? store.delete()
    }
    do {
        let policy = policyOption()
        let pub = try writeKey(try generateKey(policy: policy), to: path, store: store)
        emit(["ok": true, "key": url(path).path, "publicKey": pub, "policy": policy.rawValue,
              "store": store == .file(path) ? "file" : "keychain"])
    } catch { fail(error) }

case "pubkey":
    requireTrustedCaller()
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: try keyStore().read())
        emit(["ok": true, "publicKey": key.publicKey.x963Representation.base64EncodedString()])
    } catch { fail(error) }

case "keychain":
    emit(["ok": true, "available": keychainAvailable(), "team": ownTeam ?? ""])

case "migrate":
    requireTrustedCaller()
    do {
        guard case .keychain(let account) = keyStore() else { usage("migrate needs --store keychain:ACCOUNT") }
        try migrateToKeychain(file: required("--key"), account: account)
        emit(["ok": true])
    } catch { fail(error) }

case "delete-key":
    requireTrustedCaller()
    do {
        let store = keyStore()
        if store.exists() { try store.delete() }
        emit(["ok": true])
    } catch { fail(error) }

case "verify-token":
    // The control socket's peer (agent): its audit token, taken by the agent with LOCAL_PEERTOKEN.
    requireTrustedCaller()
    guard let raw = options["--token"], let token = Data(base64Encoded: raw), token.count == MemoryLayout<audit_token_t>.size
    else { usage("--token BASE64 (audit token)") }
    if let team = ownTeam {
        emit(["ok": true, "trusted": isTrusted(auditToken: token, team: team)])
    } else {
        emit(["ok": true, "trusted": true, "unchecked": true]) // ad-hoc build: no team to check against
    }

case "wrap":
    requireTrustedCaller()
    do {
        let pub: Data
        if let b64 = options["--pub-b64"] {
            guard let d = Data(base64Encoded: b64) else { usage("--pub-b64 is not Base64") }
            pub = d
        } else {
            pub = readPublicKey(required("--pub"))
        }
        let blob = try ECIES.wrap(options["--in"].map(read) ?? readStdinBase64(), forPublicKey: pub)
        if let out = options["--out"] {
            try Files.writePrivate(blob, to: url(out))
            emit(["ok": true, "bytes": blob.count])
        } else {
            emit(["ok": true, "blob": blob.base64EncodedString()])
        }
    } catch { fail(error) }

case "unwrap":
    requireTrustedCaller()
    do {
        let result = try await unwrap(
            keyPath: required("--key"), blob: options["--in"].map(read) ?? readStdinBase64(),
            reason: options["--reason"] ?? defaultReason, preauth: flags.contains("--preauth"), store: keyStore())
        // Plaintext only goes through the pipe to the calling process (sshvault agent / CLI), never
        // into a file (M5: --out from the M0 spike removed).
        var out: [String: Any] = [
            "ok": true, "unwrapMillis": result.millis, "plaintext": result.plaintext.base64EncodedString(),
        ]
        if let p = result.preauthMillis { out["preauthMillis"] = p }
        emit(out)
    } catch { fail(error) }

case "prompt":
    requireTrustedCaller()
    do {
        let reason = required("--reason")
        try await evaluate(LAContext(), reason: reason)
        emit(["ok": true])
    } catch { fail(error) }

case "selftest":
    requireTrustedCaller()
    // State in the folder: device.key, device.key.pub, vault.wrapped, state.json.
    // The plaintext is never stored, only its SHA-256.
    let dir = url(required("--dir"))
    let keyPath = dir.appendingPathComponent("device.key").path
    let wrappedURL = dir.appendingPathComponent("vault.wrapped")
    let stateURL = dir.appendingPathComponent("state.json")
    var out: [String: Any] = ["time": ISO8601DateFormatter().string(from: Date())]
    out.merge(processInfo()) { a, _ in a }
    do {
        var state: [String: Any]
        if let data = try? Data(contentsOf: stateURL),
           let existing = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        {
            state = existing
            out["phase"] = "existing"
        } else {
            let policy = policyOption()
            let pub = try writeKey(try generateKey(policy: policy), to: keyPath)
            var secret = Data(count: 32)
            let status = secret.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
            guard status == errSecSuccess else { throw SEError.io("SecRandomCopyBytes: \(status)") }
            let blob = try ECIES.wrap(secret, forPublicKey: Data(base64Encoded: pub)!)
            try Files.writePrivate(blob, to: wrappedURL)
            state = [
                "createdAt": out["time"]!, "createdBootTime": systemBootTime(),
                "policy": policy.rawValue, "sha256": sha256Hex(secret),
                "createdBy": (out["launchdLabel"] as? String) ?? "shell",
            ]
            try Files.writePrivate(
                try JSONSerialization.data(withJSONObject: state, options: [.sortedKeys]), to: stateURL)
            out["phase"] = "created"
        }
        out["policy"] = state["policy"]
        out["afterReboot"] = (state["createdBootTime"] as? Int) != systemBootTime()

        let result = try await unwrap(
            keyPath: keyPath, blob: try Data(contentsOf: wrappedURL),
            reason: options["--reason"] ?? defaultReason, preauth: flags.contains("--preauth"))
        let matches = sha256Hex(result.plaintext) == state["sha256"] as? String
        out["ok"] = matches
        out["unwrapMillis"] = result.millis
        if let p = result.preauthMillis { out["preauthMillis"] = p }
        if !matches { out["error"] = "unwrapped value does not match the stored hash" }
        emit(out)
        exit(matches ? 0 : 1)
    } catch { fail(error, out) }

case "caller":
    // M6.0 spike: who called the helper? Reads the code signature of the parent process and,
    // with --team, checks it against that Team ID. Basis for "the helper serves only our
    // own signed binaries" (DESIGN.md, M6).
    let ppid = getppid()
    var guest: SecCode?
    let attrs = [kSecGuestAttributePid: NSNumber(value: ppid)] as CFDictionary
    let st = SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest)
    guard st == errSecSuccess, let guest else {
        fail(SEError.io("SecCodeCopyGuestWithAttributes: \(st)"))
    }
    var staticCode: SecStaticCode?
    SecCodeCopyStaticCode(guest, [], &staticCode)
    var info: CFDictionary?
    if let staticCode {
        SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
    }
    let d = (info as? [String: Any]) ?? [:]
    var out: [String: Any] = [
        "ok": true,
        "pid": Int(ppid),
        "identifier": d[kSecCodeInfoIdentifier as String] as? String ?? "",
        "team": d[kSecCodeInfoTeamIdentifier as String] as? String ?? "",
    ]
    if let team = options["--team"] {
        var req: SecRequirement?
        let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        if SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req {
            out["matches"] = SecCodeCheckValidity(guest, [], req) == errSecSuccess
        }
    }
    emit(out)

case "notify":
    // Notifications as sshvault itself (instead of osascript, where they appeared as Script
    // Editor and stayed in Notification Center). --remove-after takes it away again: signatures
    // and unlock notices only need to show up briefly; sign.log keeps the record.
    requireTrustedCaller()
    guard Bundle.main.bundleURL.pathExtension == "app", Bundle.main.bundleIdentifier != nil else {
        fail(SEError.invalidInput("notifications need the helper inside the app bundle"), ["unsupported": true])
    }
    // macOS only lets a bundle post that LaunchServices knows; a helper nested in
    // Contents/Helpers is not registered when the app is installed (tried: "Notifications are
    // not allowed for this application" until it was).
    LSRegisterURL(Bundle.main.bundleURL as CFURL, false)
    let center = UNUserNotificationCenter.current()
    do {
        guard try await center.requestAuthorization(options: [.alert, .sound]) else {
            fail(SEError.invalidInput("notifications are turned off for sshvault"), ["denied": true])
        }
        let content = UNMutableNotificationContent()
        content.title = options["--title"] ?? "" // macOS shows "sshvault" above it anyway
        content.body = required("--text")
        let id = UUID().uuidString
        // Buttons: this process waits for the click and only reports it; the agent decides what
        // it means. macOS delivers the click to the running helper (tried 23 Dec 2026).
        let actions = notificationActions()
        let clicks = ClickReporter(notification: id)
        if !actions.isEmpty {
            center.delegate = clicks
            center.setNotificationCategories([UNNotificationCategory(
                identifier: "offer", actions: actions, intentIdentifiers: [])])
            content.categoryIdentifier = "offer"
        }
        let req = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            center.add(req) { error in
                if let error { done.resume(throwing: error) } else { done.resume() }
            }
        }
        emit(["ok": true])
        // The caller has its answer; it does not wait for the removal.
        if actions.isEmpty, let fd = request.channel { close(fd) }
        if let s = options["--remove-after"], let seconds = Double(s), seconds > 0 {
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            center.removeDeliveredNotifications(withIdentifiers: [id])
            // Removal is asynchronous; give it a moment before the process ends.
            try await Task.sleep(nanoseconds: 300_000_000)
        }
        withExtendedLifetime(clicks) {} // the center holds its delegate weakly
        exit(0)
    } catch { fail(error) }

case "download":
    // For pair (waiting for an approval written on another Mac): a Mac that only read its
    // local copy of manifest.json did not see the approval until the file was opened by hand.
    // A coordinated read is what opening does; it lets iCloud Drive bring the file up to date.
    requireTrustedCaller()
    let file = url(required("--path"))
    do {
        let values = try file.resourceValues(forKeys: [.isUbiquitousItemKey, .ubiquitousItemDownloadingStatusKey])
        guard values.isUbiquitousItem == true else {
            emit(["ok": true, "ubiquitous": false])
            exit(0)
        }
        if values.ubiquitousItemDownloadingStatus != .current {
            try FileManager.default.startDownloadingUbiquitousItem(at: file)
        }
        var coordinationError: NSError?
        NSFileCoordinator().coordinate(readingItemAt: file, options: [], error: &coordinationError) { _ in }
        if let coordinationError { throw coordinationError }
        let after = try? file.resourceValues(forKeys: [.ubiquitousItemDownloadingStatusKey])
        emit(["ok": true, "ubiquitous": true,
              "status": after?.ubiquitousItemDownloadingStatus?.rawValue ?? ""])
    } catch { fail(error) }

case "watch":
    // For the agent: on screen lock, screen saver, sleep and user switch it discards
    // approvals and the vault key. Any process of the user can also forge these notifications;
    // that only triggers an extra lock, never an unlock.
    let distributed = DistributedNotificationCenter.default()
    for (name, event) in [
        ("com.apple.screenIsLocked", "locked"),
        ("com.apple.screensaver.didstart", "screensaver"),
        ("com.apple.screenIsUnlocked", "unlocked"),
    ] {
        distributed.addObserver(forName: Notification.Name(name), object: nil, queue: .main) { _ in
            emit(["event": event])
        }
    }
    let workspace = NSWorkspace.shared.notificationCenter
    for (name, event) in [
        (NSWorkspace.willSleepNotification, "sleep"),
        (NSWorkspace.screensDidSleepNotification, "screens-sleep"),
        (NSWorkspace.sessionDidResignActiveNotification, "session-inactive"),
    ] {
        workspace.addObserver(forName: name, object: nil, queue: .main) { _ in emit(["event": event]) }
    }
    // When the agent ends, stdin closes: then exit as well.
    Thread.detachNewThread {
        _ = FileHandle.standardInput.readDataToEndOfFile()
        exit(0)
    }
    emit(["event": "ready"])
    runMainLoopForever()

default:
    usage("unknown command \(command)")
}
