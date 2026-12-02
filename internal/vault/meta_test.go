package vault

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestMetaOnImportAndGenerate(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()

	gh, err := u.GenerateWithMeta("ed25519", "github", "github", Meta{Hosts: []string{"github.com"}})
	if err != nil {
		t.Fatal(err)
	}
	work, err := u.ImportWithMeta(genKeys(t)["ed25519"], "github-work", "work",
		Meta{Hosts: []string{"github.com", "gitlab.com"}, Aliases: map[string][]string{"github.com": {"github-work"}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(gh.Hosts, ",") != "github.com" || len(gh.Aliases) != 0 || !slices.Equal(work.Aliases["github.com"], []string{"github-work"}) || len(work.Aliases) != 1 {
		t.Fatalf("meta: %+v / %+v", gh, work)
	}
	list, _ := f.vault.List()
	for _, i := range list {
		if i.Name == "github-work" && (!slices.Equal(i.Aliases["github.com"], []string{"github-work"}) || len(i.Hosts) != 2) {
			t.Fatalf("List lost meta: %+v", i)
		}
	}
	f.expectVerify(nil)
}

func TestMetaValidation(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()
	key := genKeys(t)["ed25519"]
	const fp = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
	bad := map[string]Meta{
		"space in host":          {Hosts: []string{"git hub.com"}},
		"newline in host":        {Hosts: []string{"github.com\nHost *"}},
		"empty host":             {Hosts: []string{""}},
		"duplicate host":         {Hosts: []string{"a.example", "a.example"}},
		"alias for missing host": {Hosts: []string{"a.example"}, Aliases: map[string][]string{"b.example": {"work"}}},
		"alias for wildcard":     {Hosts: []string{"*.example.com"}, Aliases: map[string][]string{"*.example.com": {"work"}}},
		"alias for fingerprint":  {Hosts: []string{fp}, Aliases: map[string][]string{fp: {"work"}}},
		"alias with wildcard":    {Hosts: []string{"a.example"}, Aliases: map[string][]string{"a.example": {"wo*rk"}}},
		"alias with space":       {Hosts: []string{"a.example"}, Aliases: map[string][]string{"a.example": {"my work"}}},
		"alias twice in one key": {Hosts: []string{"a.example", "b.example"}, Aliases: map[string][]string{"a.example": {"w"}, "b.example": {"w"}}},
		"alias twice for a host": {Hosts: []string{"a.example"}, Aliases: map[string][]string{"a.example": {"w", "w"}}},
		"alias equals a host":    {Hosts: []string{"a.example", "b.example"}, Aliases: map[string][]string{"a.example": {"b.example"}}},
		"bad fingerprint":        {Hosts: []string{"SHA256:no spaces"}},
	}
	for name, m := range bad {
		if _, err := u.ImportWithMeta(key, "k-"+strings.ReplaceAll(name, " ", "-"), "", m); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	ok := Meta{Hosts: []string{"GitHub.com", "*.prod.example.com", "10.0.0.1", "[git.example.com]:2222", fp},
		Aliases: map[string][]string{"GitHub.com": {"gh", "hub"}, "10.0.0.1": {""}, "[git.example.com]:2222": {"gitex"}}}
	info, err := u.ImportWithMeta(key, "ok", "", ok)
	if err != nil {
		t.Fatal(err)
	}
	if info.Hosts[0] != "github.com" || !slices.Equal(info.Aliases["github.com"], []string{"gh", "hub"}) {
		t.Fatalf("host names are stored lower case, aliases follow them: %+v", info)
	}
	if _, has := info.Aliases["10.0.0.1"]; has || len(info.Aliases) != 2 {
		t.Fatalf("empty aliases are dropped: %v", info.Aliases)
	}
}

func TestAliasMustBeUnique(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()
	m := Meta{Hosts: []string{"github.com"}, Aliases: map[string][]string{"github.com": {"github-work"}}}
	if _, err := u.ImportWithMeta(genKeys(t)["ed25519"], "a", "", m); err != nil {
		t.Fatal(err)
	}
	if _, err := u.ImportWithMeta(genKeys(t)["ed25519"], "b", "", m); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate alias: %v", err)
	}
	other := Meta{Hosts: []string{"gitlab.com"}, Aliases: map[string][]string{"gitlab.com": {"github-work"}}}
	if _, err := u.ImportWithMeta(genKeys(t)["ed25519"], "c", "", other); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("same alias for another host: %v", err)
	}
	// The key's own alias does not block a change of that key.
	if _, err := u.SetMeta("a", Meta{Hosts: []string{"github.com", "x.example"}, Aliases: m.Aliases}); err != nil {
		t.Fatal(err)
	}
}

func TestSetMeta(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	u := f.unlock()
	defer u.Close()

	info, err := u.SetMeta("github", Meta{Hosts: []string{"github.com"}, Aliases: map[string][]string{"github.com": {"gh"}}})
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "github" || !slices.Equal(info.Aliases["github.com"], []string{"gh"}) || string(info.PublicKey.Marshal()) != string(gh.PublicKey.Marshal()) {
		t.Fatalf("SetMeta: %+v", info)
	}
	if _, err := os.Stat(f.entryPath(gh)); !os.IsNotExist(err) {
		t.Error("old entry file should be gone (rewritten under a new ID)")
	}
	signWith(t, f.vault, mustFind(t, f.vault, "github"))
	f.expectVerify(nil)

	info, err = u.SetMeta("github", Meta{}) // clear
	if err != nil || len(info.Hosts) != 0 || len(info.Aliases) != 0 {
		t.Fatalf("clear: %+v %v", info, err)
	}
	if _, err := u.SetMeta("nope", Meta{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

// Hosts in the entry file are covered by the manifest hash: changing them in iCloud is tampering.
func TestTamperedHostsDetected(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	u := f.unlock()
	info, _ := u.SetMeta("github", Meta{Hosts: []string{"github.com"}})
	u.Close()
	f.editJSON(f.entryPath(info), func(m map[string]any) { m["hosts"] = []any{"*"} })
	f.expectVerify(ErrTampered)
}

// Values from iCloud are validated on read: a newline would otherwise end up in the generated
// ssh config. Such an entry is skipped like any other broken entry.
func TestInvalidMetaFromICloudRejected(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	u := f.unlock()
	info, _ := u.SetMeta("github", Meta{Hosts: []string{"github.com"}})
	m, _ := u.load()
	u.Close()
	f.editJSON(f.entryPath(info), func(e map[string]any) {
		e["aliases"] = map[string]any{"github.com": []any{"x\nHost *\n  ProxyCommand evil"}}
	})
	// keep the manifest consistent so that only validation can catch it
	raw, _ := os.ReadFile(f.entryPath(info))
	m.Entries[info.ID] = fileHash(raw)
	u = f.unlock() // MAC no longer matches after our manual edit, so rebuild it with the real key
	defer u.Close()
	if err := u.v.writeManifest(m, u.keys.mac); err != nil {
		t.Fatal(err)
	}
	list, err := f.vault.List()
	if !errors.Is(err, ErrTampered) || len(list) != 0 {
		t.Fatalf("invalid alias from iCloud: %d entries, %v", len(list), err)
	}
}

// Between v0.1.0-40 and -41 an alias was stored as a single string per host. Such entries are
// read as one alias (and written as a list the next time they change).
func TestSingleStringAliasIsRead(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	u := f.unlock()
	info, _ := u.SetMeta("github", Meta{Hosts: []string{"github.com"}})
	m, _ := u.load()
	u.Close()
	f.editJSON(f.entryPath(info), func(e map[string]any) { e["aliases"] = map[string]any{"github.com": "gh"} })
	raw, _ := os.ReadFile(f.entryPath(info))
	m.Entries[info.ID] = fileHash(raw)
	u = f.unlock()
	defer u.Close()
	if err := u.v.writeManifest(m, u.keys.mac); err != nil {
		t.Fatal(err)
	}
	list, err := f.vault.List()
	if err != nil || len(list) != 1 || !slices.Equal(list[0].Aliases["github.com"], []string{"gh"}) {
		t.Fatalf("%+v %v", list, err)
	}
	info, err = u.SetMeta("github", Meta{Hosts: list[0].Hosts, Aliases: list[0].Aliases})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(f.entryPath(info))
	if !strings.Contains(string(raw), `"github.com": [`) {
		t.Fatalf("written as a list again:\n%s", raw)
	}
}
