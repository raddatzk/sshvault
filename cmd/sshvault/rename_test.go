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
