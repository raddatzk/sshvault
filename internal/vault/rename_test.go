package vault

import (
	"errors"
	"os"
	"slices"
	"testing"
)

func TestRename(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	gh := f.importKey("github", keys["ed25519"])
	f.importKey("server", keys["ecdsa"])
	u := f.unlock()
	defer u.Close()
	if _, err := u.SetMeta("github", Meta{Hosts: []string{"github.com"}, Aliases: map[string][]string{"github.com": {"gh"}}}); err != nil {
		t.Fatal(err)
	}

	info, err := u.Rename("github", "  github-personal ")
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "github-personal" || string(info.PublicKey.Marshal()) != string(gh.PublicKey.Marshal()) ||
		!slices.Equal(info.Hosts, []string{"github.com"}) || !slices.Equal(info.Aliases["github.com"], []string{"gh"}) || info.Comment != gh.Comment {
		t.Fatalf("Rename: %+v", info)
	}
	if _, err := os.Stat(f.entryPath(gh)); !os.IsNotExist(err) {
		t.Error("old entry file should be gone (rewritten under a new ID)")
	}
	if _, err := u.Find("github"); !errors.Is(err, ErrNotFound) {
		t.Errorf("old name still found: %v", err)
	}
	signWith(t, f.vault, mustFind(t, f.vault, "github-personal"))
	f.expectVerify(nil)

	for _, tc := range []struct{ from, to string }{
		{"github-personal", "server"},          // taken
		{"github-personal", "github-personal"}, // unchanged
		{"github-personal", ""},
		{"github-personal", "bad\nname"},
	} {
		if _, err := u.Rename(tc.from, tc.to); err == nil {
			t.Errorf("rename %q to %q: no error", tc.from, tc.to)
		}
	}
	if _, err := u.Rename("server", "github-personal"); !errors.Is(err, ErrDuplicate) {
		t.Errorf("taken name: %v", err)
	}
	if _, err := u.Rename("nope", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	f.expectVerify(nil)
}
