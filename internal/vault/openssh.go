package vault

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// ParseOpenSSH liest einen privaten OpenSSH-Schlüssel (ed25519, ECDSA, RSA). Nur wenn er
// verschlüsselt ist, wird passphrase aufgerufen; die Passphrase wird danach überschrieben.
func ParseOpenSSH(pemBytes []byte, passphrase func() ([]byte, error)) (crypto.PrivateKey, error) {
	key, err := ssh.ParseRawPrivateKey(pemBytes)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		pass, perr := passphrase()
		if perr != nil {
			return nil, perr
		}
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, pass)
		clear(pass)
	}
	if err != nil {
		return nil, err
	}
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		return *k, nil
	case ed25519.PrivateKey, *ecdsa.PrivateKey, *rsa.PrivateKey:
		return k, nil
	default:
		return nil, fmt.Errorf("sshvault: Schlüsseltyp %T wird nicht unterstützt (ed25519, ECDSA, RSA)", key)
	}
}

// newSigner baut einen Signer; release überschreibt den privaten Schlüssel, soweit Go das
// zulässt. Für ed25519 ist das der Schlüssel selbst; bei RSA und ECDSA liegen die Werte in
// big.Int, deren Speicher sich nicht zuverlässig löschen lässt (DESIGN.md, Restrisiko).
func newSigner(key any) (ssh.Signer, func(), error) {
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		return newSigner(*k)
	case ed25519.PrivateKey:
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			return nil, nil, err
		}
		return s, func() { clear(k) }, nil
	case *ecdsa.PrivateKey, *rsa.PrivateKey:
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			return nil, nil, err
		}
		return s, func() {}, nil
	default:
		return nil, nil, fmt.Errorf("sshvault: Schlüsseltyp %T wird nicht unterstützt", key)
	}
}
