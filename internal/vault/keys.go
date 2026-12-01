package vault

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"sync"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/agent"
)

// Keys provides the vault to the agent (agent.Keys). The vault key is unwrapped on the first
// signature and stays in memory until Lock; from M3 on, screen lock and sleep clear it.
type Keys struct {
	v      *Vault
	reason string
	// OnUnlock runs after each unlock with the verified vault (e.g. to regenerate the ssh
	// config, so that changes from other Macs arrive). Optional.
	OnUnlock func(*Unlocked)
	// Warn receives problems with individual entries; the remaining keys stay available.
	Warn func(error)
	mu   sync.Mutex
	u    *Unlocked
}

func NewKeys(v *Vault, reason string) *Keys { return &Keys{v: v, reason: reason} }

// List returns the unauthenticated list (display only) before unlocking, and afterwards
// the one from the verified manifest.
func (k *Keys) List() ([]agent.Entry, error) {
	k.mu.Lock()
	u := k.u
	k.mu.Unlock()
	var infos []Info
	var err error
	if u != nil {
		infos, err = u.List()
		if staleUnlock(err) {
			// Do not fall back to the unverified list: injected entries must not appear in
			// ssh-add -L after unlocking. The next signature unlocks again.
			k.dropUnlocked(u)
			return nil, err
		}
	} else {
		infos, err = k.v.List()
	}
	if err != nil && infos == nil {
		return nil, err
	}
	if err != nil && k.Warn != nil {
		k.Warn(err)
	}
	out := make([]agent.Entry, len(infos))
	for i, info := range infos {
		out[i] = agent.Entry{ID: info.ID, PublicKey: info.PublicKey, Comment: info.Name, Hosts: info.Hosts}
	}
	return out, nil
}

func (k *Keys) Lookup(pub ssh.PublicKey) (agent.Entry, error) {
	entries, err := k.List()
	if err != nil {
		return agent.Entry{}, err
	}
	for _, e := range entries {
		if string(e.PublicKey.Marshal()) == string(pub.Marshal()) {
			return e, nil
		}
	}
	return agent.Entry{}, agent.ErrUnknownKey
}

func (k *Keys) Signer(e agent.Entry) (ssh.Signer, func(), error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.unlockLocked(k.reason); err != nil {
		return nil, nil, err
	}
	signer, info, release, err := k.u.signerWithInfo(e.ID)
	if staleUnlock(err) {
		// Vault key no longer matches (e.g. rotated by another process) or tampering:
		// discard it; the next request unlocks again and checks the binding in doing so.
		k.u.Close()
		k.u = nil
	}
	if err != nil {
		return nil, nil, err
	}
	// Lookup may stem from unauthenticated data (before unlocking): only sign if the
	// decrypted key is the requested one and the name shown by the approval dialog is
	// the verified name.
	if string(signer.PublicKey().Marshal()) != string(e.PublicKey.Marshal()) {
		release()
		return nil, nil, tampered("entry %s does not belong to the requested key", e.ID)
	}
	if info.Name != e.Comment {
		release()
		return nil, nil, tampered("entry %s: name in the dialog (%q) is not the verified one (%q)", e.ID, e.Comment, info.Name)
	}
	return signer, release, nil
}

// Unlocked reports whether the vault key is in memory.
func (k *Keys) Unlocked() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.u != nil
}

// Unlock unlocks with the text of the approval dialog (approve.Vault): a single
// Touch ID dialog for approval and the Secure Enclave.
func (k *Keys) Unlock(reason string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.unlockLocked(reason)
}

func (k *Keys) unlockLocked(reason string) error {
	if k.u != nil {
		return nil
	}
	u, err := k.v.Unlock(reason)
	if err != nil {
		return err
	}
	k.u = u
	if k.OnUnlock != nil {
		k.OnUnlock(u)
	}
	return nil
}

func staleUnlock(err error) bool {
	return errors.Is(err, ErrTampered) || errors.Is(err, ErrVaultMismatch)
}

func (k *Keys) dropUnlocked(u *Unlocked) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.u == u {
		k.u.Close()
		k.u = nil
	}
}

// Lock discards the vault key from memory.
func (k *Keys) Lock() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.u != nil {
		k.u.Close()
		k.u = nil
	}
}

func hmacEqual(a, b []byte) bool { return hmac.Equal(a, b) }

func jsonIndent(v any) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
