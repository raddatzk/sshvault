package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sshvault/internal/approve"
)

// Renaming a key carries the until-lock confirmations of its rules over, but only valid ones.
func TestRenameCarriesConfirmations(t *testing.T) {
	mac := func(data []byte) []byte {
		h := hmac.New(sha256.New, []byte("vault key"))
		h.Write(data)
		return h.Sum(nil)
	}
	const (
		ro      = "match key veyq-ro host github.com"
		roNew   = "match key veyq-deploy host github.com"
		roApp   = "match key veyq-ro app Claude"
		roAppNw = "match key veyq-deploy app Claude"
		other   = "match key other"
	)
	file := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(file, []byte(`# comment
approve-for 1m
`+ro+`
  approve-for until-lock
`+roApp+`
  approve-for until-lock
`+other+`
  approve-for until-lock
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := approve.WriteConfirmations(file, map[string][]byte{
		ro:    mac(approve.ConfirmationData(ro)),
		roApp: []byte("forged"),
		other: mac(approve.ConfirmationData(other)),
		// stale entry for the text the unconfirmed rule gets: must not confirm it
		roAppNw: mac(approve.ConfirmationData(roAppNw)),
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := approve.LoadConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := cfg.RenameKey("veyq-ro", "veyq-deploy")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveRenamedRules(file, cfg, renamed, mac); err != nil {
		t.Fatal(err)
	}
	got, err := approve.LoadConfirmations(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !bytes.Equal(got[roNew], mac(approve.ConfirmationData(roNew))) || !bytes.Equal(got[other], mac(approve.ConfirmationData(other))) {
		t.Fatalf("confirmations: %q", got)
	}
	raw, _ := os.ReadFile(file)
	if !strings.Contains(string(raw), roNew+"\n") || !strings.Contains(string(raw), roAppNw+"\n") || strings.Contains(string(raw), "veyq-ro") {
		t.Fatalf("config:\n%s", raw)
	}
}

// Removing a key removes the rules that name it, with their confirmations: a new key with the
// same name must not inherit them. Patterns and other keys stay.
func TestRemoveKeyRules(t *testing.T) {
	const (
		ro      = "match key veyq-ro host github.com"
		roApp   = "match key veyq-ro app Claude"
		pattern = "match key veyq-*"
		other   = "match key other"
	)
	file := filepath.Join(t.TempDir(), "config")
	text := "# comment\napprove-for 2m\n" + ro + "\n  approve-for until-lock\n" + roApp + "\n  notify no\n" +
		pattern + "\n  approve-for until-lock\n" + other + "\n  approve-for until-lock\n"
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := approve.WriteConfirmations(file, map[string][]byte{ro: []byte("a"), pattern: []byte("b"), other: []byte("c")}); err != nil {
		t.Fatal(err)
	}
	load := func() *approve.Config {
		cfg, err := approve.LoadConfig(file)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	gone, err := removeKeyRules(file, load(), "unknown")
	if raw, _ := os.ReadFile(file); err != nil || len(gone) != 0 || string(raw) != text {
		t.Fatalf("no rule for the key, file rewritten: %v %v\n%s", gone, err, raw)
	}
	gone, err = removeKeyRules(file, load(), "veyq-ro")
	if err != nil || strings.Join(gone, "|") != ro+"|"+roApp {
		t.Fatalf("removed %q, %v", gone, err)
	}
	raw, _ := os.ReadFile(file)
	if s := string(raw); strings.Contains(s, "veyq-ro") || !strings.Contains(s, pattern+"\n") || !strings.Contains(s, other+"\n") || !strings.Contains(s, "approve-for 2m\n") {
		t.Fatalf("config:\n%s", s)
	}
	macs, err := approve.LoadConfirmations(file)
	if err != nil || len(macs) != 2 || string(macs[pattern]) != "b" || string(macs[other]) != "c" {
		t.Fatalf("confirmations: %q %v", macs, err)
	}
}
