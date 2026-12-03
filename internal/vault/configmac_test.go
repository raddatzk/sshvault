package vault

import (
	"bytes"
	"testing"
)

// until-lock rules are confirmed with a MAC only the unlocked vault can compute (DESIGN.md,
// "Approval rules"): the same on every unlock, different for other data and other vaults.
func TestConfigMAC(t *testing.T) {
	f := newFixture(t)
	u1 := f.unlock()
	a := u1.ConfigMAC([]byte("key veyq-ro"))
	u1.Close()
	u2 := f.unlock()
	defer u2.Close()
	if b := u2.ConfigMAC([]byte("key veyq-ro")); !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatalf("not stable across unlocks: %x vs %x", a, b)
	}
	if bytes.Equal(a, u2.ConfigMAC([]byte("key github"))) {
		t.Fatal("same MAC for other data")
	}
	other := newFixture(t)
	u3 := other.unlock()
	defer u3.Close()
	if bytes.Equal(a, u3.ConfigMAC([]byte("key veyq-ro"))) {
		t.Fatal("same MAC in another vault")
	}

	keys := NewKeys(f.vault, "test")
	if _, ok := keys.ConfigMAC([]byte("key veyq-ro")); ok {
		t.Fatal("a MAC without the vault key")
	}
	if err := keys.Unlock("test"); err != nil {
		t.Fatal(err)
	}
	if got, ok := keys.ConfigMAC([]byte("key veyq-ro")); !ok || !bytes.Equal(got, a) {
		t.Fatalf("Keys.ConfigMAC: %x %v", got, ok)
	}
	keys.Lock()
	if _, ok := keys.ConfigMAC([]byte("key veyq-ro")); ok {
		t.Fatal("a MAC after locking")
	}
}
