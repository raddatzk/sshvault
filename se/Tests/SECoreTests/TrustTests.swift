import Testing

@testable import SECore

struct TrustTests {
    @Test func keyStoreFromOptions() throws {
        #expect(try KeyStore(store: nil, keyPath: "/x/device.key") == .file("/x/device.key"))
        #expect(try KeyStore(store: "keychain:/Users/a/Library/Application Support/sshvault", keyPath: "/x")
            == .keychain(account: "/Users/a/Library/Application Support/sshvault"))
        #expect(throws: (any Error).self) { try KeyStore(store: "file:/x", keyPath: "/x") }
        #expect(throws: (any Error).self) { try KeyStore(store: "keychain:", keyPath: "/x") }
    }

    @Test func callerRequirementNamesTeamAndBothBinaries() {
        let r = Trust.callerRequirement(team: "MDQY93XVHF")
        #expect(r.hasPrefix("anchor apple generic and certificate leaf[subject.OU] = \"MDQY93XVHF\""))
        #expect(r.contains("identifier \"me.raddatz.sshvault\""))
        #expect(r.contains("identifier \"me.raddatz.sshvault.sshvault\""))
        #expect(Trust.accessGroup(team: "MDQY93XVHF") == "MDQY93XVHF.me.raddatz.sshvault")
        #expect(!r.contains("1.2.840.113635.100.6.1.13"))
        #expect(Trust.callerRequirement(team: "MDQY93XVHF", developerIDOnly: true)
            .hasSuffix("and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"))
    }

    @Test func teamIDShape() {
        #expect(Trust.isTeamID("MDQY93XVHF"))
        #expect(!Trust.isTeamID(""))
        #expect(!Trust.isTeamID("mdqy93xvhf"))
        #expect(!Trust.isTeamID("MDQY93XVH\""))
    }
}
