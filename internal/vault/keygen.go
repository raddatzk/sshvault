package vault

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
)

// Generate erzeugt einen neuen SSH-Schlüssel direkt im Speicher und verschlüsselt ihn in den
// Tresor. Der private Schlüssel berührt die Platte nie im Klartext (anders als mit ssh-keygen
// und anschließendem Import: gelöschte Dateien bleiben auf SSDs, in Snapshots und Backups).
// Typen: ed25519 (Standard), ecdsa (P-256) für Systeme ohne ed25519.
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
		return Info{}, fmt.Errorf("sshvault: Schlüsseltyp %q nicht unterstützt (ed25519, ecdsa)", typ)
	}
	return u.Import(key, name, comment)
}
