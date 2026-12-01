package vault

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sync"
)

// State is the local state of this device, outside iCloud
// (~/Library/Application Support/sshvault/state.json). It remembers which vault the
// device is bound to and which counter it saw last. This exposes a rolled-back
// manifest and a substituted vault.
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

// bound returns the binding, or nil if the device does not know a vault yet.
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

// observe checks a verified manifest counter against the last one seen and
// remembers higher values (e.g. changes from another device).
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
