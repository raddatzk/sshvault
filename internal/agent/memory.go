package agent

import (
	"bytes"
	"sync"

	"golang.org/x/crypto/ssh"
)

// MemoryKeys holds keys in plaintext in memory. Only M1; replaced by the vault from M2 on.
type MemoryKeys struct {
	mu   sync.RWMutex
	keys []memoryKey
}

type memoryKey struct {
	signer  ssh.Signer
	comment string
	hosts   []string
}

func NewMemoryKeys() *MemoryKeys { return &MemoryKeys{} }

func (m *MemoryKeys) Add(signer ssh.Signer, comment string) {
	m.AddEntry(signer, Entry{Comment: comment})
}

// AddEntry adds a key with entry metadata (comment, hosts).
func (m *MemoryKeys) AddEntry(signer ssh.Signer, e Entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys = append(m.keys, memoryKey{signer, e.Comment, e.Hosts})
}

func (m *MemoryKeys) List() ([]Entry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Entry, len(m.keys))
	for i, k := range m.keys {
		out[i] = Entry{PublicKey: k.signer.PublicKey(), Comment: k.comment, Hosts: k.hosts}
	}
	return out, nil
}

func (m *MemoryKeys) Lookup(pub ssh.PublicKey) (Entry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wanted := pub.Marshal()
	for _, k := range m.keys {
		if bytes.Equal(k.signer.PublicKey().Marshal(), wanted) {
			return Entry{PublicKey: k.signer.PublicKey(), Comment: k.comment, Hosts: k.hosts}, nil
		}
	}
	return Entry{}, ErrUnknownKey
}

func (m *MemoryKeys) Signer(e Entry) (ssh.Signer, func(), error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wanted := e.PublicKey.Marshal()
	for _, k := range m.keys {
		if bytes.Equal(k.signer.PublicKey().Marshal(), wanted) {
			return k.signer, func() {}, nil
		}
	}
	return nil, nil, ErrUnknownKey
}
