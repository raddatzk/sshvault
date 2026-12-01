import Foundation
import Security
import SECore

// M6.4: the device key in the keychain and the caller check. Both apply only when the helper is
// signed by a team (app bundle); ad-hoc builds (formula, make build) keep the M0 behaviour.

/// Team ID of this helper's own signature, nil when signed ad hoc.
let ownTeam: String? = {
    var code: SecCode?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
    var staticCode: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
    var info: CFDictionary?
    SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
    guard let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String,
          Trust.isTeamID(team) else { return nil }
    return team
}()

/// Checks a process against the caller requirement of our team.
func isTrusted(pid: pid_t, team: String) -> Bool {
    var guest: SecCode?
    let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess, let guest else { return false }
    var req: SecRequirement?
    guard SecRequirementCreateWithString(Trust.callerRequirement(team: team) as CFString, [], &req) == errSecSuccess,
          let req else { return false }
    return SecCodeCheckValidity(guest, [], req) == errSecSuccess
}

/// A team-signed helper serves only the app and its CLI (the parent process). Without this, any
/// process of the user could start the helper and show a Touch ID dialog with text of its choice,
/// or use the device key. The parent is checked by PID; if it exits, the PID becomes launchd's
/// and the check fails, and the parent is checked again afterwards to catch a change in between.
func requireTrustedCaller() {
    guard let team = ownTeam else { return }
    let parent = getppid()
    guard parent > 1, isTrusted(pid: parent, team: team), getppid() == parent else {
        fail(SEError.invalidInput("sshvault-se only serves sshvault itself (caller not signed by team \(team))"))
    }
}

// MARK: - Key store

extension KeyStore {
    private func query(_ team: String, _ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: KeyStore.service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: Trust.accessGroup(team: team),
            kSecAttrSynchronizable as String: false,
        ]
    }

    private func requireTeam() throws -> String {
        guard let team = ownTeam else { throw SEError.io("the keychain needs the signed sshvault app") }
        return team
    }

    func read() throws -> Data {
        switch self {
        case .file(let path):
            return try Data(contentsOf: URL(fileURLWithPath: (path as NSString).expandingTildeInPath))
        case .keychain(let account):
            var q = query(try requireTeam(), account)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            let st = SecItemCopyMatching(q as CFDictionary, &out)
            guard st == errSecSuccess, let data = out as? Data else {
                throw SEError.io("device key not in the keychain (\(st))")
            }
            return data
        }
    }

    func exists() -> Bool {
        switch self {
        case .file(let path):
            return FileManager.default.fileExists(atPath: (path as NSString).expandingTildeInPath)
        case .keychain:
            return (try? read()) != nil
        }
    }

    /// Stores the key blob; never overwrites an existing one.
    func write(_ data: Data) throws {
        switch self {
        case .file(let path):
            try Files.writePrivate(data, to: URL(fileURLWithPath: (path as NSString).expandingTildeInPath))
        case .keychain(let account):
            var q = query(try requireTeam(), account)
            q[kSecValueData as String] = data
            // Only on this Mac, only while it is unlocked; never in iCloud Keychain or backups.
            q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            q[kSecAttrLabel as String] = "sshvault device key"
            let st = SecItemAdd(q as CFDictionary, nil)
            guard st == errSecSuccess else {
                throw SEError.io(st == errSecDuplicateItem ? "a device key is already in the keychain" : "SecItemAdd: \(st)")
            }
        }
    }

    func delete() throws {
        switch self {
        case .file(let path):
            try FileManager.default.removeItem(atPath: (path as NSString).expandingTildeInPath)
        case .keychain(let account):
            let st = SecItemDelete(query(try requireTeam(), account) as CFDictionary)
            guard st == errSecSuccess || st == errSecItemNotFound else { throw SEError.io("SecItemDelete: \(st)") }
        }
    }
}

/// Is the keychain access group usable (signed app bundle with the entitlement)?
func keychainAvailable() -> Bool {
    guard let team = ownTeam else { return false }
    let q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: KeyStore.service + ".probe",
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrAccessGroup as String: Trust.accessGroup(team: team),
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    let st = SecItemCopyMatching(q as CFDictionary, nil)
    return st == errSecSuccess || st == errSecItemNotFound
}

/// Moves a device key file into the keychain: store, read back, compare, then remove the file
/// (overwritten first; SSDs may keep copies, but the blob is useless without this Mac's Secure
/// Enclave).
func migrateToKeychain(file path: String, account: String) throws {
    let file = KeyStore.file(path)
    let keychain = KeyStore.keychain(account: account)
    let blob = try file.read()
    if let existing = try? keychain.read() {
        guard existing == blob else { throw SEError.io("a different device key is already in the keychain") }
    } else {
        try keychain.write(blob)
    }
    guard try keychain.read() == blob else { throw SEError.io("keychain read-back differs") }
    let url = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
    if let h = try? FileHandle(forWritingTo: url) {
        h.write(Data(count: blob.count))
        try? h.synchronize()
        try? h.close()
    }
    try file.delete()
}
