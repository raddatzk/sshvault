package vault

import (
	"testing"
	"time"
)

// Review after M6: OnUnlock asked Unlocked() (the agent publishes its state) while Keys still
// held its lock: the agent hung after its first unlock.
func TestOnUnlockMayQueryTheState(t *testing.T) {
	f := newFixture(t)
	k := NewKeys(f.vault, "x")
	var seen bool
	k.OnUnlock = func(*Unlocked) { seen = k.Unlocked() }
	done := make(chan error)
	go func() { done <- k.Unlock("x") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Unlock with an OnUnlock that queries the state deadlocked")
	}
	if !seen {
		t.Fatal("OnUnlock must see the vault as unlocked")
	}
}

// Status (control socket) must not wait for an open Touch ID dialog, and a lock during the
// dialog must not leave the vault key in memory.
func TestLockDuringUnlockDialog(t *testing.T) {
	f := newFixture(t)
	f.enclave.started = make(chan struct{})
	f.enclave.release = make(chan struct{})
	k := NewKeys(f.vault, "x")
	done := make(chan error)
	go func() { done <- k.Unlock("x") }()
	<-f.enclave.started

	queried := make(chan bool)
	go func() { queried <- k.Unlocked() }()
	select {
	case u := <-queried:
		if u {
			t.Fatal("unlocked before the dialog was answered")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Unlocked() waited for the open dialog")
	}

	k.Lock() // screen locked while the dialog is open
	close(f.enclave.release)
	if err := <-done; err == nil {
		t.Fatal("an unlock interrupted by a lock must report an error")
	}
	if k.Unlocked() {
		t.Fatal("the vault key from a dialog during which the screen was locked must not stay in memory")
	}
}
