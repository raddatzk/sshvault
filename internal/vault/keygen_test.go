package vault

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateKeys(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()
	for typ, wantType := range map[string]string{"ed25519": "ssh-ed25519", "ecdsa": "ecdsa-sha2-nistp256"} {
		info, err := u.Generate(typ, "new-"+typ, "comment")
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if info.PublicKey.Type() != wantType || info.Name != "new-"+typ || info.Comment != "comment" {
			t.Fatalf("%s: %+v", typ, info)
		}
		s, release, err := u.Signer(info.ID)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := s.Sign(rand.Reader, []byte("x"))
		if err != nil || info.PublicKey.Verify([]byte("x"), sig) != nil {
			t.Fatalf("%s: signature: %v", typ, err)
		}
		release()
	}
	if _, err := u.Generate("dsa", "old", ""); err == nil {
		t.Fatal("unknown type must be rejected")
	}
	if _, err := u.Generate("ed25519", "new-ed25519", ""); err == nil {
		t.Fatal("duplicate name must be rejected")
	}
	// No plaintext private key anywhere in the vault directory.
	filepath.Walk(f.dir, func(p string, fi os.FileInfo, _ error) error {
		if !fi.IsDir() {
			raw, _ := os.ReadFile(p)
			if strings.Contains(string(raw), "PRIVATE KEY") {
				t.Errorf("%s contains plaintext", p)
			}
		}
		return nil
	})
}
