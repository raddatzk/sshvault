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

// Kryptografie des Tresors (DESIGN.md, „Verfahren“). Nur zusammengesetzt aus
// x/crypto/chacha20poly1305 und der Standardbibliothek (crypto/hkdf, crypto/hmac).
//
// Aus dem Vault Key werden per HKDF-SHA256 (Salt = Tresor-ID) getrennte Schlüssel abgeleitet:
//   entry  – XChaCha20-Poly1305 für die Einträge
//   mac    – HMAC-SHA256 über das Manifest
//   key-id – öffentlicher Fingerabdruck des Vault Keys; das Gerät merkt ihn sich lokal und
//            erkennt so einen untergeschobenen Tresor

const vaultKeySize = 32

type derivedKeys struct {
	entry []byte
	mac   []byte
	keyID string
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
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand schlägt auf macOS nicht fehl
	}
	return b
}

// newID liefert eine zufällige UUID (Version 4) für Tresor, Einträge und Geräte.
func newID() string {
	b := randomBytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// entryAAD bindet das Chiffrat an Tresor, Eintrags-ID, Format und öffentlichen Schlüssel.
// Längenpräfixierte SSH-Kodierung, damit keine zwei Werte dieselbe AAD ergeben.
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
		return nil, tampered("Nonce hat %d Byte", len(nonce))
	}
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, tampered("Eintrag lässt sich nicht entschlüsseln")
	}
	return pt, nil
}

// manifestMAC rechnet über die kanonische JSON-Form des Manifests ohne MAC. Alle Felder
// sind Zahlen, Strings, Bytes oder Maps (sortiert), die Form ist also eindeutig.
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
