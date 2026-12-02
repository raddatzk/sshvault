package vault

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// ErrWrongKeyPassphrase: the passphrase of an encrypted key file is wrong.
var ErrWrongKeyPassphrase = errors.New("sshvault: wrong passphrase for the key file")

// ParseOpenSSH reads an OpenSSH private key (ed25519, ECDSA, RSA). passphrase is called
// only if the key is encrypted; the passphrase is overwritten afterwards.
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
		if errors.Is(err, x509.IncorrectPasswordError) {
			err = ErrWrongKeyPassphrase
		}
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
		return nil, fmt.Errorf("sshvault: key type %T is not supported (ed25519, ECDSA, RSA)", key)
	}
}

// newSigner builds a signer; release overwrites the private key as far as Go allows.
// For ed25519 that is the key itself; for RSA and ECDSA the values live in big.Int,
// whose memory cannot be wiped reliably (DESIGN.md, residual risk).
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
		return nil, nil, fmt.Errorf("sshvault: key type %T is not supported", key)
	}
}
