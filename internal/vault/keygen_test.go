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
		info, err := u.Generate(typ, "neu-"+typ, "kommentar")
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if info.PublicKey.Type() != wantType || info.Name != "neu-"+typ || info.Comment != "kommentar" {
			t.Fatalf("%s: %+v", typ, info)
		}
		s, release, err := u.Signer(info.ID)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := s.Sign(rand.Reader, []byte("x"))
		if err != nil || info.PublicKey.Verify([]byte("x"), sig) != nil {
			t.Fatalf("%s: Signatur: %v", typ, err)
		}
		release()
	}
	if _, err := u.Generate("dsa", "alt", ""); err == nil {
		t.Fatal("unbekannter Typ muss abgelehnt werden")
	}
	if _, err := u.Generate("ed25519", "neu-ed25519", ""); err == nil {
		t.Fatal("doppelter Name muss abgelehnt werden")
	}
	// Kein Klartext eines privaten Schlüssels irgendwo im Tresor-Ordner.
	filepath.Walk(f.dir, func(p string, fi os.FileInfo, _ error) error {
		if !fi.IsDir() {
			raw, _ := os.ReadFile(p)
			if strings.Contains(string(raw), "PRIVATE KEY") {
				t.Errorf("%s enthält Klartext", p)
			}
		}
		return nil
	})
}
