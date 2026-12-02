package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"sshvault/internal/vault"
)

func stepsFor(t *testing.T, input string) (*stepIO, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	return &stepIO{out: &out, in: bufio.NewReader(strings.NewReader(input))}, &out
}

func lines(t *testing.T, out *bytes.Buffer) []map[string]any {
	t.Helper()
	var res []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %q", l)
		}
		res = append(res, m)
	}
	return res
}

func TestStepsConfirmAndShow(t *testing.T) {
	s, out := stepsFor(t, "yes\nno\n")
	s.show("pairing-code", "ABCD-EFGH", "ignored in steps mode")
	if !s.confirm("fingerprint", "JVAE-0WMQ", "Same fingerprint?") {
		t.Fatal("yes not accepted")
	}
	if s.confirm("fingerprint", "JVAE-0WMQ", "Same fingerprint?") {
		t.Fatal("no accepted")
	}
	if s.confirm("fingerprint", "x", "q") {
		t.Fatal("closed stdin must not confirm")
	}
	got := lines(t, out)
	if got[0]["step"] != "show" || got[0]["kind"] != "pairing-code" || got[0]["value"] != "ABCD-EFGH" {
		t.Errorf("show: %v", got[0])
	}
	if got[1]["step"] != "confirm" || got[1]["value"] != "JVAE-0WMQ" || got[1]["text"] != "Same fingerprint?" {
		t.Errorf("confirm: %v", got[1])
	}
}

func TestStepsSecret(t *testing.T) {
	s, out := stepsFor(t, "my secret pass\n")
	p, err := s.secret("recovery-passphrase", "Recovery passphrase: ")
	if err != nil || string(p) != "my secret pass" {
		t.Fatalf("secret: %q %v", p, err)
	}
	if got := lines(t, out); got[0]["step"] != "secret" || got[0]["kind"] != "recovery-passphrase" {
		t.Errorf("secret step: %v", got[0])
	}
	if strings.Contains(out.String(), "my secret pass") {
		t.Fatal("the secret must not be echoed")
	}
}

// The app shows the new recovery passphrase once and has it typed back, as in the terminal.
type fakeIO struct {
	terminalIO
	shown    string
	typeBack func(string) string
}

func (f *fakeIO) showSecret(_, value, _ string)         { f.shown = value }
func (f *fakeIO) secret(string, string) ([]byte, error) { return []byte(f.typeBack(f.shown)), nil }

func TestNewRecoveryPassphraseTypeBack(t *testing.T) {
	f := &fakeIO{typeBack: strings.ToLower}
	got, err := newRecoveryPassphrase(f, "New")
	if err != nil {
		t.Fatalf("typed back (lower case): %v", err)
	}
	want, _ := vault.NormalizePassphrase(f.shown)
	if f.shown == "" || string(got) != string(want) {
		t.Fatal("returned passphrase differs from the shown one")
	}
	f = &fakeIO{typeBack: func(string) string { return "wrong" }}
	if _, err := newRecoveryPassphrase(f, "New"); err == nil {
		t.Fatal("a wrong type-back must fail")
	}
}
