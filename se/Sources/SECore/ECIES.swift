import CryptoKit
import Foundation
import Security

/// Wrapping the vault key for a device key (DESIGN.md, section on wrapping the vault key per device).
///
/// Format and procedure are exactly `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`
/// for P-256:
///
///     blob = ephemeralPublicKey (65 bytes, X9.63 uncompressed) || ciphertext || tag (16 bytes)
///     z    = ECDH(devicePrivateKey, ephemeralPublicKey)
///     k||iv = X9.63-KDF-SHA256(z, sharedInfo: ephemeralPublicKey, 32 bytes)   // AES-128 key + 16-byte IV
///     plaintext = AES-GCM-Open(k, iv, ciphertext, tag)
///
/// Wrapping uses Security.framework (reference implementation, needs only the public key).
/// Unwrapping uses CryptoKit building blocks, because a Secure Enclave key that lives in a
/// `dataRepresentation` file instead of the keychain can only be used through CryptoKit.
/// The tests check that both sides match Security.framework bit for bit.
public enum ECIES {
    public static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    static let ephemeralKeyLength = 65
    static let tagLength = 16
    static let aesKeyLength = 16
    static let ivLength = 16

    /// Wraps `plaintext` for the holder of the private key belonging to `publicKeyX963`.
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
            throw SEError.invalidInput("ECIES algorithm not supported for this key")
        }
        guard let blob = SecKeyCreateEncryptedData(key, algorithm, plaintext as CFData, &error) else {
            throw SEError.security("SecKeyCreateEncryptedData", error?.takeRetainedValue())
        }
        return blob as Data
    }

    /// Unwraps `blob`. `agree` performs the ECDH step with the private device key
    /// (Secure Enclave in production, software key in tests). For SE keys with an
    /// access policy this triggers the Touch ID prompt.
    public static func unwrap(
        _ blob: Data,
        agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret
    ) throws -> Data {
        let bytes = [UInt8](blob)
        guard bytes.count >= ephemeralKeyLength + tagLength else {
            throw SEError.invalidInput("ciphertext too short (\(bytes.count) bytes)")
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
