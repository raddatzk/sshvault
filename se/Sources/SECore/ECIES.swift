import CryptoKit
import Foundation
import Security

/// Verpacken des Vault Keys für einen Geräteschlüssel (DESIGN.md, „Vault Key pro Gerät verpacken“).
///
/// Format und Verfahren sind exakt `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`
/// für P-256:
///
///     blob = ephemeralPublicKey (65 Byte, X9.63 unkomprimiert) || ciphertext || tag (16 Byte)
///     z    = ECDH(devicePrivateKey, ephemeralPublicKey)
///     k||iv = X9.63-KDF-SHA256(z, sharedInfo: ephemeralPublicKey, 32 Byte)   // AES-128-Key + 16-Byte-IV
///     plaintext = AES-GCM-Open(k, iv, ciphertext, tag)
///
/// Verpackt wird mit Security.framework (Referenzimplementierung, braucht nur den öffentlichen Schlüssel).
/// Entpackt wird mit CryptoKit-Bausteinen, weil sich ein Secure-Enclave-Schlüssel, der als
/// `dataRepresentation`-Datei statt im Schlüsselbund liegt, nur über CryptoKit ansprechen lässt.
/// Die Tests prüfen, dass beide Seiten bitgenau zu Security.framework passen.
public enum ECIES {
    public static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    static let ephemeralKeyLength = 65
    static let tagLength = 16
    static let aesKeyLength = 16
    static let ivLength = 16

    /// Verpackt `plaintext` für den Inhaber des privaten Schlüssels zu `publicKeyX963`.
    public static func wrap(_ plaintext: Data, forPublicKey publicKeyX963: Data) throws -> Data {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(publicKeyX963 as CFData, attributes as CFDictionary, &error) else {
            throw SEError.security("SecKeyCreateWithData", error?.takeRetainedValue())
        }
        guard SecKeyIsAlgorithmSupported(key, .encrypt, algorithm) else {
            throw SEError.invalidInput("ECIES-Algorithmus für diesen Schlüssel nicht unterstützt")
        }
        guard let blob = SecKeyCreateEncryptedData(key, algorithm, plaintext as CFData, &error) else {
            throw SEError.security("SecKeyCreateEncryptedData", error?.takeRetainedValue())
        }
        return blob as Data
    }

    /// Entpackt `blob`. `agree` führt den ECDH-Schritt mit dem privaten Geräteschlüssel aus
    /// (Secure Enclave im Betrieb, Software-Schlüssel in Tests). Löst bei SE-Schlüsseln mit
    /// Zugriffsregel die Touch-ID-Abfrage aus.
    public static func unwrap(
        _ blob: Data,
        agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret
    ) throws -> Data {
        let bytes = [UInt8](blob)
        guard bytes.count >= ephemeralKeyLength + tagLength else {
            throw SEError.invalidInput("Chiffrat zu kurz (\(bytes.count) Byte)")
        }
        let ephemeral = Data(bytes[0..<ephemeralKeyLength])
        let ciphertext = Data(bytes[ephemeralKeyLength..<(bytes.count - tagLength)])
        let tag = Data(bytes[(bytes.count - tagLength)...])

        let ephemeralKey = try P256.KeyAgreement.PublicKey(x963Representation: ephemeral)
        let shared = try agree(ephemeralKey)
        let derived = shared.x963DerivedSymmetricKey(
            using: SHA256.self,
            sharedInfo: ephemeral,
            outputByteCount: aesKeyLength + ivLength
        )
        let material = derived.withUnsafeBytes { [UInt8]($0) }
        let key = SymmetricKey(data: material[0..<aesKeyLength])
        let iv = Data(material[aesKeyLength...])

        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ciphertext, tag: tag)
        return try AES.GCM.open(box, using: key)
    }
}
