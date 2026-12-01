package vault

import (
	"crypto/hmac"
	"encoding/json"
	"sync"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/agent"
)

// Keys stellt den Tresor dem Agent bereit (agent.Keys). Der Vault Key wird beim ersten
// Signieren entpackt und bleibt bis Lock im Speicher; ab M3 leeren Bildschirmsperre und
// Ruhezustand ihn.
type Keys struct {
	v      *Vault
	reason string
	// Warn erhält Probleme mit einzelnen Einträgen; die übrigen Schlüssel bleiben verfügbar.
	Warn func(error)
	mu   sync.Mutex
	u    *Unlocked
}

func NewKeys(v *Vault, reason string) *Keys { return &Keys{v: v, reason: reason} }

// List liefert vor dem Entsperren die unauthentisierte Liste (nur zum Anzeigen), danach
// die aus dem geprüften Manifest.
func (k *Keys) List() ([]agent.Entry, error) {
	k.mu.Lock()
	u := k.u
	k.mu.Unlock()
	var infos []Info
	var err error
	if u != nil {
		infos, err = u.List()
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
		out[i] = agent.Entry{ID: info.ID, PublicKey: info.PublicKey, Comment: info.Name}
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
	if err != nil {
		return nil, nil, err
	}
	// Lookup kann aus unauthentisierten Daten stammen (vor dem Entsperren): Nur signieren,
	// wenn der entschlüsselte Schlüssel der angefragte ist und der Name, den der
	// Freigabedialog gezeigt hat, der geprüfte Name ist.
	if string(signer.PublicKey().Marshal()) != string(e.PublicKey.Marshal()) {
		release()
		return nil, nil, tampered("Eintrag %s gehört nicht zum angefragten Schlüssel", e.ID)
	}
	if info.Name != e.Comment {
		release()
		return nil, nil, tampered("Eintrag %s: Name im Dialog (%q) ist nicht der geprüfte (%q)", e.ID, e.Comment, info.Name)
	}
	return signer, release, nil
}

// Unlocked meldet, ob der Vault Key im Speicher ist.
func (k *Keys) Unlocked() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.u != nil
}

// Unlock entsperrt mit dem Text des Freigabedialogs (approve.Vault): ein einziger
// Touch-ID-Dialog für Freigabe und Secure Enclave.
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
	return nil
}

// Lock verwirft den Vault Key aus dem Speicher.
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
