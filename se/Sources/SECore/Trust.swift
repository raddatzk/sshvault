import Foundation

/// Where the device key blob lives (M6.4): a file (formula and development builds) or the data
/// protection keychain in the team's access group (signed app bundle).
public enum KeyStore: Equatable {
    case file(String)
    case keychain(account: String)

    public static let keychainPrefix = "keychain:"
    /// kSecAttrService of the device key item.
    public static let service = "me.raddatz.sshvault.device-key"

    /// "--store keychain:ACCOUNT" selects the keychain; without it the key is the file at --key.
    public init(store: String?, keyPath: String) throws {
        guard let store else {
            self = .file(keyPath)
            return
        }
        guard store.hasPrefix(Self.keychainPrefix) else {
            throw SEError.invalidInput("--store must be keychain:ACCOUNT")
        }
        let account = String(store.dropFirst(Self.keychainPrefix.count))
        guard !account.isEmpty else { throw SEError.invalidInput("--store keychain: needs an account") }
        self = .keychain(account: account)
    }
}

/// Who may use the helper when it is signed by a team (M6.4, DESIGN.md "Closing the main risk"):
/// only the app and its bundled CLI, signed by the same team.
public enum Trust {
    public static let callerIdentifiers = ["me.raddatz.sshvault", "me.raddatz.sshvault.sshvault"]

    /// Marker OID of Developer ID Application certificates.
    public static let developerIDRequirement = "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"

    /// Code signing requirement for an allowed caller of the given team. A helper signed with
    /// Developer ID (release) only accepts callers signed the same way, so that development
    /// builds of the same team (Apple Development) cannot use a released device key.
    public static func callerRequirement(team: String, developerIDOnly: Bool = false) -> String {
        let ids = callerIdentifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ")
        var r = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and (\(ids))"
        if developerIDOnly { r += " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" }
        return r
    }

    /// The keychain access group of the team: TEAM.me.raddatz.sshvault.
    public static func accessGroup(team: String) -> String { "\(team).me.raddatz.sshvault" }

    /// Team IDs are ten upper-case letters or digits; anything else is not used in a requirement.
    public static func isTeamID(_ s: String) -> Bool {
        s.count == 10 && s.allSatisfy { $0.isASCII && ($0.isUppercase || $0.isNumber) }
    }
}
