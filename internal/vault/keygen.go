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
	var key crypto.PrivateKey
	switch typ {
	case "", "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return Info{}, err
		}
		defer clear(k)
		key = k
	case "ecdsa":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return Info{}, err
		}
		key = k
	default:
		return Info{}, fmt.Errorf("sshvault: key type %q not supported (ed25519, ecdsa)", typ)
	}
	return u.Import(key, name, comment)
}
