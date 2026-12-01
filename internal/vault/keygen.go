package vault

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
)

// Generate creates a new SSH key directly in memory and encrypts it into the vault. The
// private key never touches the disk in plaintext (unlike ssh-keygen followed by an import:
// deleted files linger on SSDs, in snapshots and in backups).
// Types: ed25519 (default), ecdsa (P-256) for systems without ed25519.
func (u *Unlocked) Generate(typ, name, comment string) (Info, error) {
	return u.GenerateWithMeta(typ, name, comment, Meta{})
}

// generateKey returns a new private key and a cleanup that overwrites it where Go allows.
func generateKey(typ string) (crypto.PrivateKey, func(), error) {
	switch typ {
	case "", "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k, func() { clear(k) }, nil
	case "ecdsa":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k, func() {}, nil
	default:
		return nil, nil, fmt.Errorf("sshvault: key type %q not supported (ed25519, ecdsa)", typ)
	}
}
