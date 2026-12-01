package agent

import (
	"bytes"
	"sync"

	"golang.org/x/crypto/ssh"
)

// MemoryKeys hält Schlüssel im Klartext im Speicher. Nur M1; ab M2 ersetzt durch den Tresor.
type MemoryKeys struct {
	mu   sync.RWMutex
	keys []memoryKey
}

type memoryKey struct {
	signer  ssh.Signer
	comment string
}

func NewMemoryKeys() *MemoryKeys { return &MemoryKeys{} }

func (m *MemoryKeys) Add(signer ssh.Signer, comment string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys = append(m.keys, memoryKey{signer, comment})
}

func (m *MemoryKeys) List() ([]Entry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Entry, len(m.keys))
	for i, k := range m.keys {
		out[i] = Entry{PublicKey: k.signer.PublicKey(), Comment: k.comment}
	}
	return out, nil
}

func (m *MemoryKeys) Signer(pub ssh.PublicKey) (ssh.Signer, Entry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wanted := pub.Marshal()
	for _, k := range m.keys {
		if bytes.Equal(k.signer.PublicKey().Marshal(), wanted) {
			return k.signer, Entry{PublicKey: k.signer.PublicKey(), Comment: k.comment}, nil
		}
	}
	return nil, Entry{}, ErrUnknownKey
}
