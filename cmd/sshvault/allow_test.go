package main

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sshvault/internal/approve"
	"sshvault/internal/enclave"
)

func TestAllowRule(t *testing.T) {
	e := &env{home: t.TempDir()}
	if err := os.WriteFile(e.configFile(), []byte("match key a\n  approve-for 1m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := allowRule(e, "15m", strings.NewReader(`{"key":"github","host":"github.com","app":"Claude","program":"git"}`)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(e.configFile())
	if !strings.Contains(string(raw), "match key github host github.com app Claude program git\n  approve-for 15m\n") || !strings.Contains(string(raw), "match key a\n") {
		t.Fatalf("config:\n%s", raw)
	}
	for d, in := range map[string]string{"16m": `{"key":"x"}`, "15m": `{}`, "1m": `{"key":"x","until_lock":true}`, "2m": "x"} {
		if allowRule(e, d, strings.NewReader(in)) == nil {
			t.Errorf("%s %s: error expected", d, in)
		}
	}
	if after, _ := os.ReadFile(e.configFile()); string(after) != string(raw) {
		t.Fatal("a refused rule changed the file")
	}
}

func TestOfferClick(t *testing.T) {
	cr := approve.Criteria{Key: "github"}
	var saved, opened, extended []string
	o := &offers{log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		save:   func(d string, c approve.Criteria) error { saved = append(saved, d+" "+c.Key); return nil },
		extend: func(c approve.Criteria) { extended = append(extended, c.Key) },
		open:   func(c approve.Criteria) error { opened = append(opened, c.Key); return nil }}
	for _, id := range []string{"15m", "until-lock", "customize", "", "1h"} {
		o.clicked(id, cr)
	}
	if strings.Join(saved, ",") != "15m github,until-lock github" || strings.Join(opened, ",") != "github" {
		t.Fatalf("saved %q, opened %q", saved, opened)
	}
	if len(extended) != 2 {
		t.Fatalf("extended %q, want once per saved rule", extended)
	}
}

// A click that did not work must not look as if it had; a cancelled Touch ID dialog is no surprise.
func TestOfferFailureIsShown(t *testing.T) {
	failed := 0
	var err error
	o := &offers{log: slog.New(slog.NewTextHandler(io.Discard, nil)), failed: func() { failed++ }, extend: func(approve.Criteria) {},
		save: func(string, approve.Criteria) error { return err }}
	for _, c := range []struct {
		err  error
		want int
	}{{nil, 0}, {errors.New("exit status 1: " + enclave.ErrCanceled.Error() + " (…)"), 0}, {errors.New("disk full"), 1}} {
		err, failed = c.err, 0
		o.clicked(offerUntilLock, approve.Criteria{Key: "github"})
		if failed != c.want {
			t.Errorf("%v: %d notices, want %d", c.err, failed, c.want)
		}
	}
}

func TestAppBundle(t *testing.T) {
	for exe, want := range map[string]string{
		"/Applications/sshvault.app/Contents/Helpers/sshvault": "/Applications/sshvault.app",
		"/opt/homebrew/bin/sshvault":                           "",
		filepath.Join("/x", "Contents", "Helpers", "sshvault"): "",
	} {
		if got := appBundle(exe); got != want {
			t.Errorf("%s: %q, want %q", exe, got, want)
		}
	}
}
