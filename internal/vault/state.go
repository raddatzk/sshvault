package vault

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sync"
)

// State ist der lokale Zustand dieses Geräts, außerhalb von iCloud
// (~/Library/Application Support/sshvault/state.json). Er merkt sich, an welchen Tresor
// das Gerät gebunden ist und welchen Zähler es zuletzt gesehen hat. Damit fallen ein
// zurückgespieltes Manifest und ein untergeschobener Tresor auf.
type State struct {
	path string
	mu   sync.Mutex
}

type binding struct {
	VaultID string `json:"vault_id"`
	KeyID   string `json:"key_id"`
	Counter uint64 `json:"counter"`
}

type stateData struct {
	Vault *binding `json:"vault,omitempty"`
}

func OpenState(path string) *State { return &State{path: path} }

func (s *State) read() (stateData, error) {
	var d stateData
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	return d, json.Unmarshal(raw, &d)
}

func (s *State) write(d stateData) error {
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, raw)
}

// bound liefert die Bindung oder nil, wenn das Gerät noch keinen Tresor kennt.
func (s *State) bound() (*binding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.read()
	return d.Vault, err
}

func (s *State) bind(b binding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(stateData{Vault: &b})
}

// observe prüft einen verifizierten Manifest-Zähler gegen den zuletzt gesehenen und
// merkt sich höhere Werte (z. B. Änderungen von einem anderen Gerät).
func (s *State) observe(vaultID string, counter uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.read()
	if err != nil {
		return err
	}
	if d.Vault == nil || d.Vault.VaultID != vaultID {
		return ErrVaultMismatch
	}
	if counter < d.Vault.Counter {
		return ErrRollback
	}
	if counter > d.Vault.Counter {
		d.Vault.Counter = counter
		return s.write(d)
	}
	return nil
}
