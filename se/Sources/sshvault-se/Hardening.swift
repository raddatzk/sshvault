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

/// Is this helper signed with Developer ID (a release)? Then callers must be too.
let ownIsDeveloperID: Bool = {
    var code: SecCode?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return false }
    var req: SecRequirement?
    guard SecRequirementCreateWithString(Trust.developerIDRequirement as CFString, [], &req) == errSecSuccess,
          let req else { return false }
    return SecCodeCheckValidity(code, [], req) == errSecSuccess
}()

/// Checks the process behind an audit token against the caller requirement of our team. The
/// token carries the PID version, which changes on exec: a token taken before a process turned
/// itself into our CLI (exec) no longer matches and fails.
func isTrusted(auditToken: Data, team: String) -> Bool {
    var guest: SecCode?
    let attrs = [kSecGuestAttributeAudit: auditToken] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guest) == errSecSuccess, let guest else { return false }
    var req: SecRequirement?
    let text = Trust.callerRequirement(team: team, developerIDOnly: ownIsDeveloperID)
    guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req else { return false }
    return SecCodeCheckValidity(guest, [], req) == errSecSuccess
}

/// Audit token of the peer of a Unix socket (LOCAL_PEERTOKEN, taken when the pair was created).
func peerToken(_ fd: Int32) -> Data? {
    var token = audit_token_t()
    var len = socklen_t(MemoryLayout<audit_token_t>.size)
    guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0 else { return nil }
    return withUnsafeBytes(of: &token) { Data($0) }
}

/// A team-signed helper serves only the app and its CLI. Review after M6: checking the parent
/// PID was not enough, a process could start the helper and then exec our CLI. Now the request
/// itself arrives over fd 3, a socketpair our CLI created after it started; the peer's audit
/// token (with PID version) must belong to the app or CLI of our team. The command, its input
/// and the answer all travel over that socket, so nobody else can choose the dialog text or
/// read the result.
func requireTrustedCaller() {
    guard let team = ownTeam else { return }
    guard let fd = request.channel, let token = peerToken(fd), isTrusted(auditToken: token, team: team) else {
        fail(SEError.invalidInput("sshvault-se only serves sshvault itself (no request channel from a binary of team \(team))"))
    }
}

/// The request: from fd 3 when sshvault opened that channel, else from argv and stdin.
struct Request {
    let args: [String]
    let stdin: Data?
    let channel: Int32?

    static func read() -> Request {
        var st = stat()
        guard fstat(3, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK else {
            return Request(args: Array(CommandLine.arguments.dropFirst()), stdin: nil, channel: nil)
        }
        // One JSON line, at most 1 MiB.
        var buf = Data()
        var byte: UInt8 = 0
        while buf.count < 1 << 20, Darwin.read(3, &byte, 1) == 1, byte != UInt8(ascii: "\n") {
            buf.append(byte)
        }
        struct Wire: Decodable { let args: [String]; let stdin: String? }
        guard let wire = try? JSONDecoder().decode(Wire.self, from: buf) else {
            FileHandle.standardError.write(Data("Error: unreadable request on fd 3\n".utf8))
            exit(2)
        }
        return Request(args: wire.args, stdin: wire.stdin.map { Data($0.utf8) }, channel: 3)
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
