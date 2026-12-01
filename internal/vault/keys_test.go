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
	k := NewKeys(f.vault, "den Tresor für SSH entsperren")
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
		t.Fatal("List und Lookup dürfen nicht entsperren")
	}

	for i := 0; i < 2; i++ {
		signer, release, err := k.Signer(entry)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(rand.Reader, []byte("x"))
		if err != nil || gh.PublicKey.Verify([]byte("x"), sig) != nil {
			t.Fatalf("Signatur: %v", err)
		}
		release()
	}
	if got := f.enclave.unwraps - before; got != 1 {
		t.Fatalf("Vault Key %d-mal entpackt, erwartet 1 (danach aus dem Speicher)", got)
	}

	k.Lock()
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatal(err)
	}
	if got := f.enclave.unwraps - before; got != 2 {
		t.Fatalf("nach Lock: %d-mal entpackt, erwartet erneutes Entpacken", got)
	}
}

// Review-Befund 2: Lookup stammt aus unauthentisierten Daten. Zeigt ein gefälschter Eintrag
// auf eine andere ID, darf nicht mit dem falschen Schlüssel signiert werden.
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
	entry.ID = prod.ID // wie nach einem untergeschobenen, später zurückgetauschten Manifest
	if _, _, err := k.Signer(entry); !errors.Is(err, ErrTampered) {
		t.Fatalf("Signer mit fremder ID: %v, erwartet ErrTampered", err)
	}
}

// Nach dem Entsperren kommt die Liste aus dem geprüften Manifest: Eingeschleuste Einträge
// erscheinen nicht mehr in ssh-add -L.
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
		t.Fatalf("List nach Manipulation: %v, erwartet ErrTampered", err)
	}
}

func TestKeysUnlockWithReason(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "Standardtext")
	if k.Unlocked() {
		t.Fatal("frisch gesperrt erwartet")
	}
	before := f.enclave.unwraps
	if err := k.Unlock("für git den Schlüssel „github“ verwenden"); err != nil {
		t.Fatal(err)
	}
	if err := k.Unlock("nochmal"); err != nil || !k.Unlocked() {
		t.Fatal("zweites Unlock darf nicht erneut entpacken")
	}
	entry, _ := k.Lookup(gh.PublicKey)
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatal(err)
	}
	if got := f.enclave.unwraps - before; got != 1 {
		t.Fatalf("%d-mal entpackt, erwartet 1", got)
	}
	if f.enclave.lastReason != "für git den Schlüssel „github“ verwenden" {
		t.Fatalf("Secure Enclave bekam %q", f.enclave.lastReason)
	}
}

// Der Freigabedialog zeigt den Namen aus Lookup. Vor dem Entsperren ist der nicht geprüft;
// stimmt er nicht mit dem geprüften Eintrag überein, wird nicht signiert.
func TestKeysSignerRefusesNameShownInDialogIfNotVerified(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "x")
	entry, _ := k.Lookup(gh.PublicKey)
	entry.Comment = "harmlos" // so hätte ein gefälschter Listeneintrag ihn genannt
	if _, _, err := k.Signer(entry); !errors.Is(err, ErrTampered) {
		t.Fatalf("falscher Name im Dialog: %v, erwartet ErrTampered", err)
	}
}

func TestKeysUnknownKey(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "x")
	pub, _ := ssh.NewSignerFromKey(genKeys(t)["ed25519"])
	if _, err := k.Lookup(pub.PublicKey()); !errors.Is(err, agent.ErrUnknownKey) {
		t.Fatalf("unbekannter Schlüssel: %v", err)
	}
}

// release muss den ed25519-Klartext im Speicher überschreiben. Go garantiert das nicht für
// alle Kopien (GC, Parser), aber für den Schlüssel, den der Signer hält.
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
				t.Fatalf("%T: privater Schlüssel nach release nicht überschrieben", k)
			}
		}
		copy(key, ed)
	}
}
