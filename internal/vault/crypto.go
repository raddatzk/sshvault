package vault

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
)

// Vault cryptography (DESIGN.md, “Cryptography & Key Hierarchy”). Composed solely from
// x/crypto/chacha20poly1305 and the standard library (crypto/hkdf, crypto/hmac).
//
// Separate keys are derived from the vault key via HKDF-SHA256 (salt = vault ID):
//   entry  – XChaCha20-Poly1305 for the entries
//   mac    – HMAC-SHA256 over the manifest
//   key-id – public fingerprint of the vault key; the device remembers it locally and
//            thereby detects a substituted vault
//   config – HMAC-SHA256 over local settings that need the vault key to change
//            (confirmed until-lock rules in config.mac)

const vaultKeySize = 32

type derivedKeys struct {
	entry  []byte
	mac    []byte
	config []byte
	keyID  string
}

func deriveKeys(vaultKey []byte, vaultID string) (derivedKeys, error) {
	var d derivedKeys
	var err error
	if d.entry, err = hkdf.Key(sha256.New, vaultKey, []byte(vaultID), "sshvault/v1/entry", chacha20poly1305.KeySize); err != nil {
		return d, err
	}
	if d.mac, err = hkdf.Key(sha256.New, vaultKey, []byte(vaultID), "sshvault/v1/manifest-mac", 32); err != nil {
		return d, err
	}
	if d.config, err = hkdf.Key(sha256.New, vaultKey, []byte(vaultID), "sshvault/v1/config-mac", 32); err != nil {
		return d, err
	}
	id, err := hkdf.Key(sha256.New, vaultKey, []byte(vaultID), "sshvault/v1/key-id", 16)
	if err != nil {
		return d, err
	}
	d.keyID = hex.EncodeToString(id)
	return d, nil
}

func (d *derivedKeys) clear() {
	clear(d.entry)
	clear(d.mac)
	clear(d.config)
}

// ConfigMAC authenticates local settings that only someone who can unlock the vault may change
// (DESIGN.md, "Approval rules": until-lock rules). Local, not synced; a rotated vault key
// invalidates it.
func (u *Unlocked) ConfigMAC(data []byte) []byte {
	h := hmac.New(sha256.New, u.keys.config)
	h.Write(data)
	return h.Sum(nil)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on macOS
	}
	return b
}

// newID returns a random UUID (version 4) for the vault, entries and devices.
func newID() string {
	b := randomBytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// entryAAD binds the ciphertext to the vault, entry ID, format and public key.
// Length-prefixed SSH encoding, so that no two values yield the same AAD.
func entryAAD(vaultID, entryID string, format int, pub ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		Magic     string
		Format    uint32
		VaultID   string
		EntryID   string
		PublicKey []byte
	}{"sshvault-entry", uint32(format), vaultID, entryID, pub.Marshal()})
}

func seal(key, aad, plaintext []byte) (nonce, ciphertext []byte, err error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = randomBytes(chacha20poly1305.NonceSizeX)
	return nonce, aead.Seal(nil, nonce, plaintext, aad), nil
}

func open(key, aad, nonce, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, tampered("nonce has %d bytes", len(nonce))
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, tampered("entry cannot be decrypted")
	}
	return pt, nil
}

// manifestMAC is computed over the canonical JSON form of the manifest without the MAC. All
// fields are numbers, strings, bytes or maps (sorted), so the form is unambiguous.
func manifestMAC(macKey []byte, m Manifest) ([]byte, error) {
	m.MAC = nil
	canonical, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, macKey)
	h.Write(canonical)
	return h.Sum(nil), nil
}

func fileHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
