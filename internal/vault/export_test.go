package vault

import (
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestExportWithPassphrase(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	u := f.unlock()
	defer u.Close()

	out, info, err := u.Export("github", []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != gh.ID || !strings.Contains(string(out), "OPENSSH PRIVATE KEY") {
		t.Fatalf("Export: %+v / %.40q", info, out)
	}
	if _, err := ssh.ParseRawPrivateKey(out); err == nil {
		t.Fatal("export with passphrase must be encrypted")
	}
	key, err := ParseOpenSSH(out, func() ([]byte, error) { return []byte("correct horse"), nil })
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(key)
	if string(s.PublicKey().Marshal()) != string(gh.PublicKey.Marshal()) {
		t.Fatal("exported key is not the stored one")
	}
	if _, err := ParseOpenSSH(out, func() ([]byte, error) { return []byte("wrong"), nil }); !errors.Is(err, ErrWrongKeyPassphrase) {
		t.Fatalf("wrong passphrase: %v, want ErrWrongKeyPassphrase", err)
	}
}

func TestExportWithoutPassphraseIsUserChoice(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ecdsa"])
	u := f.unlock()
	defer u.Close()

	out, _, err := u.Export(gh.ID, nil) // by ID, no passphrase
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(out)
	if block == nil {
		t.Fatal("no PEM block")
	}
	key, err := ssh.ParseRawPrivateKey(out)
	if err != nil {
		t.Fatalf("unencrypted export must parse without passphrase: %v", err)
	}
	s, _ := ssh.NewSignerFromKey(key)
	if string(s.PublicKey().Marshal()) != string(gh.PublicKey.Marshal()) {
		t.Fatal("exported key is not the stored one")
	}
	if !strings.Contains(string(ssh.MarshalAuthorizedKey(s.PublicKey())), "ecdsa-sha2-nistp256") {
		t.Fatal("wrong type")
	}
}

func TestExportAndFindAreVerified(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	u := f.unlock()
	defer u.Close()

	info, err := u.Find("github")
	if err != nil || info.ID != gh.ID {
		t.Fatalf("Find: %+v %v", info, err)
	}
	if _, err := u.Find("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Find unknown: %v", err)
	}
	if _, _, err := u.Export("nope", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Export unknown: %v", err)
	}

	// An attacker with iCloud write access swaps the public key shown for the entry:
	// Find and Export must refuse instead of handing out an attacker-controlled key.
	other := f.importKey("other", genKeys(t)["ed25519"])
	raw, _ := os.ReadFile(f.entryPath(other))
	os.WriteFile(f.entryPath(gh), raw, 0o600)
	if _, err := u.Find("github"); !errors.Is(err, ErrTampered) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("Find after tampering: %v", err)
	}
	if _, _, err := u.Export(gh.ID, nil); !errors.Is(err, ErrTampered) {
		t.Fatalf("Export after tampering: %v", err)
	}
}
