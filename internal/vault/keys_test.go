package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/agent"
)

func TestKeysForAgent(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	gh := f.importKey("github", keys["ed25519"])
	f.importKey("server", keys["rsa"])
	k := NewKeys(f.vault, "unlock the vault for SSH")
	before := f.enclave.unwraps

	list, err := k.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("List: %d, %v", len(list), err)
	}
	entry, err := k.Lookup(gh.PublicKey)
	if err != nil || entry.Comment != "github" || entry.ID != gh.ID {
		t.Fatalf("Lookup: %+v, %v", entry, err)
	}
	if f.enclave.unwraps != before {
		t.Fatal("List and Lookup must not unlock")
	}

	for i := 0; i < 2; i++ {
		signer, release, err := k.Signer(entry)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(rand.Reader, []byte("x"))
		if err != nil || gh.PublicKey.Verify([]byte("x"), sig) != nil {
			t.Fatalf("signature: %v", err)
		}
		release()
	}
	if got := f.enclave.unwraps - before; got != 1 {
		t.Fatalf("vault key unwrapped %d times, expected 1 (from memory afterwards)", got)
	}

	k.Lock()
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatal(err)
	}
	if got := f.enclave.unwraps - before; got != 2 {
		t.Fatalf("after Lock: unwrapped %d times, expected another unwrap", got)
	}
}

// Review finding 2: Lookup stems from unauthenticated data. If a forged entry points to a
// different ID, the wrong key must not be used for signing.
func TestKeysSignerRefusesOtherKeyThanRequested(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	gh := f.importKey("github", keys["ed25519"])
	prod := f.importKey("prod", keys["ecdsa"])
	k := NewKeys(f.vault, "x")
	entry, err := k.Lookup(gh.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	entry.ID = prod.ID // as after a substituted manifest that was later swapped back
	if _, _, err := k.Signer(entry); !errors.Is(err, ErrTampered) {
		t.Fatalf("Signer with foreign ID: %v, expected ErrTampered", err)
	}
}

// After unlocking, the list comes from the verified manifest: injected entries no longer
// appear in ssh-add -L.
func TestKeysListVerifiedAfterUnlock(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "x")
	entry, _ := k.Lookup(gh.PublicKey)
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatal(err)
	}
	f.editJSON(f.path("manifest.json"), func(m map[string]any) {
		m["entries"].(map[string]any)["00000000-0000-4000-8000-000000000000"] = "00"
	})
	if _, err := k.List(); !errors.Is(err, ErrTampered) {
		t.Fatalf("List after tampering: %v, expected ErrTampered", err)
	}
}

func TestKeysUnlockWithReason(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "default text")
	if k.Unlocked() {
		t.Fatal("expected freshly locked")
	}
	before := f.enclave.unwraps
	if err := k.Unlock("use the key “github” for git"); err != nil {
		t.Fatal(err)
	}
	if err := k.Unlock("again"); err != nil || !k.Unlocked() {
		t.Fatal("second Unlock must not unwrap again")
	}
	entry, _ := k.Lookup(gh.PublicKey)
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatal(err)
	}
	if got := f.enclave.unwraps - before; got != 1 {
		t.Fatalf("unwrapped %d times, expected 1", got)
	}
	if f.enclave.lastReason != "use the key “github” for git" {
		t.Fatalf("Secure Enclave got %q", f.enclave.lastReason)
	}
}

// The approval dialog shows the name from Lookup. Before unlocking it is not verified;
// if it does not match the verified entry, nothing is signed.
func TestKeysSignerRefusesNameShownInDialogIfNotVerified(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "x")
	entry, _ := k.Lookup(gh.PublicKey)
	entry.Comment = "harmless" // what a forged list entry would have called it
	if _, _, err := k.Signer(entry); !errors.Is(err, ErrTampered) {
		t.Fatalf("wrong name in dialog: %v, expected ErrTampered", err)
	}
}

func TestKeysUnknownKey(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "x")
	pub, _ := ssh.NewSignerFromKey(genKeys(t)["ed25519"])
	if _, err := k.Lookup(pub.PublicKey()); !errors.Is(err, agent.ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
}

// release must overwrite the ed25519 plaintext in memory. Go does not guarantee this for
// all copies (GC, parser), but it does for the key the signer holds.
func TestReleaseZeroesEd25519(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	key := append(ed25519.PrivateKey(nil), ed...)
	for _, k := range []any{key, &key} {
		signer, release, err := newSigner(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signer.Sign(rand.Reader, []byte("x")); err != nil {
			t.Fatal(err)
		}
		release()
		for _, b := range key {
			if b != 0 {
				t.Fatalf("%T: private key not overwritten after release", k)
			}
		}
		copy(key, ed)
	}
}
