// sshvault-se – M0-Spike des Swift-Helfers (DESIGN.md, Meilenstein M0).
//
// Beantwortet: Funktionieren Secure-Enclave-Schlüssel und Touch ID aus einem lokal signierten
// LaunchAgent ohne Keychain-Entitlement? Der Geräteschlüssel liegt dafür NICHT im Schlüsselbund,
// sondern als CryptoKit-`dataRepresentation` in einer Datei (nur auf diesem Mac verwendbar).
//
// Jede Ausgabe ist eine JSON-Zeile auf stdout; Exit-Code 0 = ok, 1 = Fehler, 2 = Bedienfehler.

import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import SECore

// MARK: - Ausgabe

func emit(_ object: [String: Any]) {
    let data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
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
    if let message { FileHandle.standardError.write(Data("Fehler: \(message)\n".utf8)) }
    FileHandle.standardError.write(Data("""
    sshvault-se – Secure-Enclave-Helfer (M0-Spike)

      info                                   Secure Enclave / Touch ID verfügbar?
      keygen  --key PATH [--policy P] [--force]
                                             Geräteschlüssel erzeugen; schreibt PATH und PATH.pub
      pubkey  --key PATH                     öffentlichen Schlüssel ausgeben (ohne Touch ID)
      wrap    (--pub PATH | --pub-b64 B64) [--in FILE] [--out FILE]
                                             für den öffentlichen Schlüssel verpacken (ECIES)
      unwrap  --key PATH [--in FILE] [--out FILE] [--reason TEXT] [--preauth]
                                             entpacken; löst je nach Policy Touch ID aus
      Ohne --in: Eingabe als Base64 auf stdin. Ohne --out: Ergebnis als Base64 im JSON
      ("blob" bzw. "plaintext"). So spricht der Go-Teil mit dem Helfer.
      prompt  --reason TEXT                  nur den Touch-ID-Dialog zeigen
      watch                                  Sperre/Ruhezustand als JSON-Zeilen melden, bis stdin schließt
      selftest --dir DIR [--policy P] [--reason TEXT] [--preauth]
                                             beim ersten Lauf Schlüssel + 32 Byte verpacken,
                                             danach (auch nach Neustart) entpacken und vergleichen

      Policy P: biometry (Standard, .biometryCurrentSet) | presence (.userPresence) | none
      --preauth: erst LAContext.evaluatePolicy, dann denselben Kontext für die Secure Enclave nutzen
                 (prüft, ob Schritt 4 und 5 aus DESIGN.md mit einer einzigen Abfrage auskommen)

    """.utf8))
    exit(2)
}

// MARK: - Argumente

var args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else { usage() }
args.removeFirst()

var options: [String: String] = [:]
var flags: Set<String> = []
let flagNames: Set<String> = ["--force", "--preauth"]
var i = 0
while i < args.count {
    let name = args[i]
    guard name.hasPrefix("--") else { usage("unerwartetes Argument \(name)") }
    if flagNames.contains(name) {
        flags.insert(name)
        i += 1
    } else {
        guard i + 1 < args.count else { usage("\(name) braucht einen Wert") }
        options[name] = args[i + 1]
        i += 2
    }
}

func required(_ name: String) -> String {
    guard let value = options[name] else { usage("\(name) fehlt") }
    return value
}

func url(_ path: String) -> URL { URL(fileURLWithPath: (path as NSString).expandingTildeInPath) }

func read(_ path: String) -> Data {
    do { return try Data(contentsOf: url(path)) } catch { fail(error, ["path": path]) }
}

func readStdinBase64() -> Data {
    let text = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard let data = Data(base64Encoded: text) else { usage("stdin enthält kein Base64") }
    return data
}

/// Run-Loop für Mitteilungen; synchron, weil RunLoop.run() nicht aus async-Kontext laufen darf.
func runMainLoopForever() -> Never {
    while true { RunLoop.main.run() }
}

enum Policy: String { case biometry, presence, none }

func policyOption() -> Policy {
    let raw = options["--policy"] ?? "biometry"
    guard let policy = Policy(rawValue: raw) else { usage("unbekannte Policy \(raw)") }
    return policy
}

// MARK: - Secure Enclave

func generateKey(policy: Policy) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
    var accessFlags: SecAccessControlCreateFlags = [.privateKeyUsage]
    switch policy {
    case .biometry: accessFlags.insert(.biometryCurrentSet)
    case .presence: accessFlags.insert(.userPresence)
    case .none: break
    }
    var error: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, accessFlags, &error)
    else { throw SEError.security("SecAccessControlCreateWithFlags", error?.takeRetainedValue()) }
    return try SecureEnclave.P256.KeyAgreement.PrivateKey(compactRepresentable: false, accessControl: access)
}

func writeKey(_ key: SecureEnclave.P256.KeyAgreement.PrivateKey, to path: String) throws -> String {
    try Files.writePrivate(key.dataRepresentation, to: url(path))
    let pub = key.publicKey.x963Representation.base64EncodedString()
    try Files.writePrivate(Data((pub + "\n").utf8), to: url(path + ".pub"))
    return pub
}

func readPublicKey(_ path: String) -> Data {
    let text = String(decoding: read(path), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard let data = Data(base64Encoded: text) else { usage("\(path) enthält kein Base64") }
    return data
}

func makeContext(reason: String?) -> LAContext {
    let context = LAContext()
    if let reason { context.localizedReason = reason }
    return context
}

/// Evaluiert Touch ID. Läuft als async, damit der Run-Loop des Prozesses den Dialog bedienen kann.
func evaluate(_ context: LAContext, reason: String) async throws {
    _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
}

struct UnwrapResult { let plaintext: Data; let millis: Int; let preauthMillis: Int? }

func unwrap(keyPath: String, blob: Data, reason: String, preauth: Bool) async throws -> UnwrapResult {
    let context = makeContext(reason: reason)
    var preauthMillis: Int?
    if preauth {
        let start = Date()
        try await evaluate(context, reason: reason)
        preauthMillis = Int(Date().timeIntervalSince(start) * 1000)
    }
    let start = Date()
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: read(keyPath), authenticationContext: context)
    let plaintext = try ECIES.unwrap(blob) { try key.sharedSecretFromKeyAgreement(with: $0) }
    return UnwrapResult(
        plaintext: plaintext, millis: Int(Date().timeIntervalSince(start) * 1000), preauthMillis: preauthMillis)
}

/// Wie wurde der Prozess gestartet? Belegt im Log, dass der Lauf wirklich aus launchd kam.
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

// MARK: - Befehle

let defaultReason = "sshvault-se möchte den Vault Key entpacken"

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
    let path = required("--key")
    if FileManager.default.fileExists(atPath: url(path).path), !flags.contains("--force") {
        usage("\(path) existiert schon (--force zum Überschreiben)")
    }
    do {
        let policy = policyOption()
        let pub = try writeKey(try generateKey(policy: policy), to: path)
        emit(["ok": true, "key": url(path).path, "publicKey": pub, "policy": policy.rawValue])
    } catch { fail(error) }

case "pubkey":
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: read(required("--key")))
        emit(["ok": true, "publicKey": key.publicKey.x963Representation.base64EncodedString()])
    } catch { fail(error) }

case "wrap":
    do {
        let pub: Data
        if let b64 = options["--pub-b64"] {
            guard let d = Data(base64Encoded: b64) else { usage("--pub-b64 ist kein Base64") }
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
    do {
        let result = try await unwrap(
            keyPath: required("--key"), blob: options["--in"].map(read) ?? readStdinBase64(),
            reason: options["--reason"] ?? defaultReason, preauth: flags.contains("--preauth"))
        var out: [String: Any] = ["ok": true, "unwrapMillis": result.millis]
        if let path = options["--out"] {
            // Nur Spike/Diagnose (M0); der Go-Teil nutzt stdout. Entfällt im Release-Helfer (M5).
            try Files.writePrivate(result.plaintext, to: url(path))
            out["sha256"] = sha256Hex(result.plaintext)
        } else {
            // Klartext nur über die Pipe an den aufrufenden Prozess (sshvault-Agent / CLI).
            out["plaintext"] = result.plaintext.base64EncodedString()
        }
        if let p = result.preauthMillis { out["preauthMillis"] = p }
        emit(out)
    } catch { fail(error) }

case "prompt":
    do {
        let reason = required("--reason")
        try await evaluate(LAContext(), reason: reason)
        emit(["ok": true])
    } catch { fail(error) }

case "selftest":
    // Zustand im Ordner: device.key, device.key.pub, vault.wrapped, state.json.
    // Der Klartext wird nie gespeichert, nur sein SHA-256.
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
        if !matches { out["error"] = "entpackter Wert passt nicht zum gespeicherten Hash" }
        emit(out)
        exit(matches ? 0 : 1)
    } catch { fail(error, out) }

case "watch":
    // Für den Agent: Bei Bildschirmsperre, Bildschirmschoner, Ruhezustand und Benutzerwechsel
    // verwirft er Freigaben und Vault Key. Jeder Prozess des Benutzers kann diese Mitteilungen
    // auch fälschen; das löst aber nur ein zusätzliches Sperren aus, nie ein Entsperren.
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
    // Endet der Agent, schließt sich stdin: dann ebenfalls beenden.
    Thread.detachNewThread {
        _ = FileHandle.standardInput.readDataToEndOfFile()
        exit(0)
    }
    emit(["event": "ready"])
    runMainLoopForever()

default:
    usage("unbekannter Befehl \(command)")
}
