package vault

import (
	"encoding/pem"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// Find looks up an entry by name or ID in the verified manifest (unlike Vault.List, which is
// unauthenticated). Use it whenever a public key is handed out for authorized_keys: an
// attacker with iCloud write access could otherwise slip in their own public key.
func (u *Unlocked) Find(nameOrID string) (Info, error) {
	_, info, err := u.find(nameOrID)
	return info, err
}

func (u *Unlocked) find(nameOrID string) (entryFile, Info, error) {
	m, err := u.load()
	if err != nil {
		return entryFile{}, Info{}, err
	}
	if hash, ok := m.Entries[nameOrID]; ok {
		e, err := u.v.readEntry(nameOrID, hash)
		if err != nil {
			return entryFile{}, Info{}, err
		}
		info, err := e.info()
		return e, info, err
	}
	for id, hash := range m.Entries {
		e, err := u.v.readEntry(id, hash)
		if err != nil {
			continue // broken entries are reported by verify; their name is not trustworthy
		}
		if e.Name == nameOrID {
			info, err := e.info()
			return e, info, err
		}
	}
	return entryFile{}, Info{}, fmt.Errorf("%w: %s", ErrNotFound, nameOrID)
}

// Export returns the private key in OpenSSH format. With a passphrase it is encrypted
// (bcrypt-pbkdf + AES, as ssh-keygen does); without one it is plaintext. Whether to use a
// passphrase is the user's decision. The caller writes the result to a file and logs it.
func (u *Unlocked) Export(nameOrID string, passphrase []byte) ([]byte, Info, error) {
	e, info, err := u.find(nameOrID)
	if err != nil {
		return nil, Info{}, err
	}
	plaintext, _, err := u.decryptPlain(e)
	if err != nil {
		return nil, Info{}, err
	}
	defer clear(plaintext)
	key, err := ssh.ParseRawPrivateKey(plaintext)
	if err != nil {
		return nil, Info{}, tampered("entry %s: %v", e.ID, err)
	}
	signer, release, err := newSigner(key)
	if err != nil {
		return nil, Info{}, err
	}
	defer release()
	if string(signer.PublicKey().Marshal()) != string(info.PublicKey.Marshal()) {
		return nil, Info{}, tampered("entry %s: private and public key do not match", e.ID)
	}
	if len(passphrase) == 0 {
		return append([]byte(nil), plaintext...), info, nil
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, e.Comment, passphrase)
	if err != nil {
		return nil, Info{}, err
	}
	return pem.EncodeToMemory(block), info, nil
}
