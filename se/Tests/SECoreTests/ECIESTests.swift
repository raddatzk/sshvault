import CryptoKit
import Foundation
import Security
import Testing

@testable import SECore

/// Software-P-256-Schlüssel als Stellvertreter für den Secure-Enclave-Schlüssel.
/// Gleiche Kurve, gleiches ECDH – nur ohne Hardware.
private func softwareKey() -> P256.KeyAgreement.PrivateKey { P256.KeyAgreement.PrivateKey() }

private func secKey(from key: P256.KeyAgreement.PrivateKey) throws -> SecKey {
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        kSecAttrKeySizeInBits as String: 256,
    ]
    var error: Unmanaged<CFError>?
    guard let k = SecKeyCreateWithData(key.x963Representation as CFData, attributes as CFDictionary, &error) else {
        throw error!.takeRetainedValue()
    }
    return k
}

private func randomBytes(_ n: Int) -> Data {
    var g = SystemRandomNumberGenerator()
    return Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &g) })
}

@Suite struct ECIESTests {
    @Test func roundTripMatchesSecurityFramework() throws {
        for size in [0, 1, 32, 1000] {
            let key = softwareKey()
            let plaintext = randomBytes(size)
            let blob = try ECIES.wrap(plaintext, forPublicKey: key.publicKey.x963Representation)
            #expect(blob.count == 65 + size + 16)

            let unwrapped = try ECIES.unwrap(blob) { try key.sharedSecretFromKeyAgreement(with: $0) }
            #expect(unwrapped == plaintext)
        }
    }

    /// Gegenrichtung: Security.framework entschlüsselt, was Security.framework verpackt hat –
    /// und unser Entpacker liefert dasselbe. Belegt, dass das Format nicht nur zufällig passt.
    @Test func agreesWithSecKeyDecrypt() throws {
        let key = softwareKey()
        let plaintext = randomBytes(32)
        let blob = try ECIES.wrap(plaintext, forPublicKey: key.publicKey.x963Representation)

        var error: Unmanaged<CFError>?
        let reference = SecKeyCreateDecryptedData(try secKey(from: key), ECIES.algorithm, blob as CFData, &error)
        #expect(reference as Data? == plaintext)
        #expect(try ECIES.unwrap(blob) { try key.sharedSecretFromKeyAgreement(with: $0) } == plaintext)
    }

    @Test func wrongKeyFails() throws {
        let key = softwareKey()
        let other = softwareKey()
        let blob = try ECIES.wrap(randomBytes(32), forPublicKey: key.publicKey.x963Representation)
        #expect(throws: (any Error).self) {
            try ECIES.unwrap(blob) { try other.sharedSecretFromKeyAgreement(with: $0) }
        }
    }

    @Test func tamperingIsDetected() throws {
        let key = softwareKey()
        let blob = try ECIES.wrap(randomBytes(32), forPublicKey: key.publicKey.x963Representation)
        for index in [0, 64, 65, 80, blob.count - 1] {
            var bad = [UInt8](blob)
            bad[index] ^= 0x01
            #expect(throws: (any Error).self, "Byte \(index) verändert") {
                try ECIES.unwrap(Data(bad)) { try key.sharedSecretFromKeyAgreement(with: $0) }
            }
        }
        #expect(throws: (any Error).self) {
            try ECIES.unwrap(blob.prefix(70)) { try key.sharedSecretFromKeyAgreement(with: $0) }
        }
    }

    @Test func rejectsMalformedPublicKey() {
        #expect(throws: (any Error).self) {
            try ECIES.wrap(Data([1, 2, 3]), forPublicKey: Data(repeating: 4, count: 65))
        }
    }
}
