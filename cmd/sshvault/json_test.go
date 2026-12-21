package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/approve"
	"sshvault/internal/control"
	"sshvault/internal/i18n"
	"sshvault/internal/vault"
)

// The app reads this output (M6.1): field names are an interface and must not change silently.
func jsonKeys(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func TestKeyJSON(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	info := vault.Info{ID: "id1", Name: "github", Comment: "me@mac", PublicKey: s.PublicKey(), Created: "2026-12-01T10:00:00Z"}

	k := toKeyJSON(info)
	if got := jsonKeys(t, k); got != "comment,created,fingerprint,hosts,id,name,public_key,type" {
		t.Fatalf("fields: %s", got)
	}
	if k.Hosts == nil {
		t.Error("hosts must be [] rather than null")
	}
	if k.Type != "ssh-ed25519" || k.Fingerprint != ssh.FingerprintSHA256(s.PublicKey()) ||
		k.PublicKey != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))+" me@mac" {
		t.Errorf("values: %+v", k)
	}
	info.Hosts, info.Aliases = []string{"github.com"}, map[string][]string{"github.com": {"github-work"}}
	if got := jsonKeys(t, toKeyJSON(info)); got != "aliases,comment,created,fingerprint,hosts,id,name,public_key,type" {
		t.Fatalf("fields with alias: %s", got)
	}
	if a := toKeyJSON(info).Aliases; len(a) != 1 || a[0].Host != "github.com" || !slices.Equal(a[0].Aliases, []string{"github-work"}) {
		t.Fatalf("aliases: %+v", a)
	}
}

func TestStatusJSON(t *testing.T) {
	st := statusJSON{
		Vault: "/v", Device: deviceJSON{ID: "d1", Name: "Mac", This: true}, Binding: "fp",
		Devices: []deviceJSON{{ID: "d1", Name: "Mac", Added: "2026-12-01", This: true}},
	}
	if got := jsonKeys(t, st); got != "agent,binding,bound,device,devices,keys,pairing_requests,recovery,ssh_config,vault,vault_exists" {
		t.Fatalf("fields: %s", got)
	}
	if !strings.Contains(mustJSON(t, st), `"agent":null`) {
		t.Error("agent must be null when it is not running")
	}
	st.Agent = &control.State{Unlocked: true}
	if !strings.Contains(mustJSON(t, st), `"unlocked":true`) {
		t.Error("agent state missing")
	}
}

func TestLogTable(t *testing.T) {
	var b strings.Builder
	printLog(&b, []approve.LogLine{
		{Time: "2026-12-01T10:00:00+01:00", Result: "signed", Key: "github", Host: "github.com", Program: "git", App: "iTerm"},
		{Time: "2026-12-01T10:05:00+01:00", Result: "denied", Key: "prod", HostFP: "SHA256:abcdefghijklmnop", Program: "ssh", Error: "canceled"},
	})
	out := b.String()
	for _, want := range []string{"TIME", "RESULT", "github.com", "git (iTerm)", "denied", "canceled"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	b.Reset()
	printLog(&b, nil)
	if !strings.Contains(b.String(), "no entries") {
		t.Errorf("empty log: %q", b.String())
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestPassphraseFromStdin(t *testing.T) {
	for in, want := range map[string]string{
		"secret\n":        "secret",
		"secret\r\n":      "secret",
		" spaced pass \n": " spaced pass ",
		"\n":              "",
		"no newline":      "no newline",
	} {
		got, err := passphraseFrom(strings.NewReader(in))
		if err != nil || string(got) != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	if _, err := passphraseFrom(strings.NewReader("")); err == nil {
		t.Error("closed stdin must be an error, not an empty passphrase")
	}
	if _, err := passphraseFrom(strings.NewReader(strings.Repeat("a", 5000) + "\n")); err == nil {
		t.Error("overlong input accepted")
	}
}

func TestStatusJSONHasSSHConfig(t *testing.T) {
	st := statusJSON{SSHConfig: sshConfigJSON{File: "/x", Exists: true, Included: false}}
	if s := mustJSON(t, st); !strings.Contains(s, `"ssh_config":{"file":"/x","exists":true,"included":false}`) {
		t.Fatalf("ssh_config: %s", s)
	}
}

// Review after M6: CLI dialogs name the requesting program and clean names from argv.
func TestDialogNamesRequesterAndCleansNames(t *testing.T) {
	t.Setenv("SSHVAULT_LANG", "en")
	got := dialog(i18n.RemoveKey, "evil\nname‮")
	if !strings.HasPrefix(got, "remove the key “evil?name?” from the vault (requested by ") {
		t.Fatalf("dialog: %q", got)
	}
	// Count in the text only: the requester's path may contain an x as well.
	long, _, _ := strings.Cut(dialog(i18n.RemoveKey, strings.Repeat("x", 300)), " (requested by ")
	if strings.Count(long, "x") != 100 {
		t.Fatalf("long names must be cut: %d x", strings.Count(long, "x"))
	}
}

func TestUntilLockText(t *testing.T) {
	t.Setenv("SSHVAULT_LANG", "de")
	one := []approve.Criteria{{Key: "veyq", Host: "github.com", App: "Claude", Program: "git"}}
	if got := untilLockText(one, false); !strings.HasPrefix(got,
		"git (Claude) erlauben, den Schlüssel „veyq“ für github.com bis zur Bildschirmsperre ohne erneute Nachfrage zu nutzen (angefordert von ") {
		t.Errorf("dialog: %q", got)
	}
	if got := untilLockText(one, true); got != "git (Claude) darf den Schlüssel „veyq“ für github.com bis zur Bildschirmsperre ohne erneute Nachfrage nutzen" {
		t.Errorf("note: %q", got)
	}
	if got := untilLockText(append(one, approve.Criteria{Host: "gitlab.com"}), true); got != "2 Werkzeuge dürfen bis zur Bildschirmsperre ohne erneute Nachfrage signieren" {
		t.Errorf("note for two: %q", got)
	}
}
