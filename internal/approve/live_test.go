package approve

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sshvault/internal/agent"
)

// blockingPrompter holds the dialog open until release is closed.
type blockingPrompter struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingPrompter) Prompt(string) error {
	close(b.started)
	<-b.release
	return nil
}

// A screen lock during an open dialog must not leave the approval behind (M6.1: the dialog no
// longer holds the lock that Clear needs, so Clear runs while the dialog is open).
func TestLockDuringDialogDropsApproval(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	b := &blockingPrompter{started: make(chan struct{}), release: make(chan struct{})}
	f.a.Prompter = b
	done := make(chan error)
	go func() { done <- f.a.Approve(f.req("github")) }()
	<-b.started
	f.a.Clear()
	close(b.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := f.a.Approvals(); n != 0 {
		t.Fatalf("%d approvals after a lock during the dialog, want 0", n)
	}
	f.a.Prompter = f.prompt
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 1 {
		t.Fatal("after a lock during the dialog the next request must ask again")
	}
}

// Status queries from the control socket must not wait for an open Touch ID dialog.
func TestStateDoesNotWaitForDialog(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	b := &blockingPrompter{started: make(chan struct{}), release: make(chan struct{})}
	f.a.Prompter = b
	go f.a.Approve(f.req("github"))
	<-b.started
	got := make(chan struct{})
	go func() {
		f.a.Degraded()
		f.a.Approvals()
		f.a.SetConfig(f.a.CurrentConfig())
		close(got)
	}()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("state queries blocked by the open dialog")
	}
	close(b.release)
}

func TestApprovalsCount(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	f.a.Approve(f.req("github"))
	f.a.Approve(f.req("prod"))
	if n := f.a.Approvals(); n != 2 {
		t.Fatalf("approvals %d, want 2", n)
	}
	f.clock.advance(6 * time.Minute)
	if n := f.a.Approvals(); n != 0 {
		t.Fatalf("expired approvals counted: %d", n)
	}
	f.a.Approve(f.req("github"))
	f.a.Clear()
	if n := f.a.Approvals(); n != 0 {
		t.Fatalf("approvals after Clear: %d", n)
	}
}

func TestSetConfigAppliesToNextRequest(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	cfg, err := ParseConfig(strings.NewReader("approve-for 0\nnotify no\n"))
	if err != nil {
		t.Fatal(err)
	}
	f.a.SetConfig(cfg)
	f.a.Approve(f.req("github"))
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 2 {
		t.Fatalf("approve-for 0 after reload: %d dialogs, want 2", f.prompt.count())
	}
	if f.a.CurrentConfig().Notify {
		t.Fatal("notify no not applied")
	}
}

func TestAuditPublishesLines(t *testing.T) {
	f := newFixture(t, "")
	var got []LogLine
	au := &Audit{Approver: f.a, File: filepath.Join(t.TempDir(), "sign.log"), Log: quiet,
		Publish: func(l LogLine) { got = append(got, l) }}
	au.Record(agent.Event{Request: f.req("github"), Alg: "ssh-ed25519"})
	au.Record(agent.Event{Request: f.req("prod"), Err: errors.New("canceled")})
	if len(got) != 2 || got[0].Result != "signed" || got[0].Key != "github" || got[0].Host != "github.com" ||
		got[1].Result != "denied" || got[1].Error != "canceled" {
		t.Fatalf("published: %+v", got)
	}
}

func TestReadLogReturnsTheLastLines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sign.log")
	if _, err := ReadLog(file, 10); err != nil {
		t.Fatalf("missing log must read as empty: %v", err)
	}
	content := `{"time":"2026-12-01T10:00:00Z","result":"signed","key":"a","program":"ssh","chain":"ssh"}
not json
{"time":"2026-12-01T11:00:00Z","result":"denied","key":"b","program":"ssh","chain":"ssh","error":"canceled"}
{"time":"2026-12-01T12:00:00Z","result":"exported","key":"c","program":"sshvault","chain":"sshvault"}
`
	os.WriteFile(file, []byte(content), 0o600)
	lines, err := ReadLog(file, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0].Key != "b" || lines[1].Key != "c" {
		t.Fatalf("last 2: %+v", lines)
	}
	all, _ := ReadLog(file, 0)
	if len(all) != 3 {
		t.Fatalf("all: %d lines, want 3 (the broken one skipped)", len(all))
	}
}

// Clearing empties sign.log but leaves one line saying who cleared it: a cleared log you did
// not expect stands out like an unexpected signature.
func TestClearLogLeavesAMarker(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sign.log")
	os.WriteFile(file, []byte(`{"time":"2026-12-01T10:00:00Z","result":"signed","key":"a","program":"ssh","chain":"ssh"}
{"time":"2026-12-01T11:00:00Z","result":"exported","key":"c","program":"sshvault","chain":"sshvault"}
`), 0o600)
	caller := Description{Program: "sshvault", App: "sshvault"}
	if err := ClearLog(file, caller); err != nil {
		t.Fatal(err)
	}
	lines, err := ReadLog(file, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0].Result != "log-cleared" || lines[0].Program != "sshvault" || lines[0].Time == "" {
		t.Fatalf("after clearing: %+v", lines)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("sign.log mode: %v %v", fi.Mode(), err)
	}
	// A log that does not exist yet is created with only the marker.
	missing := filepath.Join(t.TempDir(), "sign.log")
	if err := ClearLog(missing, caller); err != nil {
		t.Fatal(err)
	}
	if lines, _ := ReadLog(missing, 0); len(lines) != 1 {
		t.Fatalf("new log: %+v", lines)
	}
}

// The dialog speaks the system language, the log stays English.
func TestDialogInGerman(t *testing.T) {
	f := newFixture(t, "")
	f.a.Lang = "de"
	d := f.a.Describe(f.req("github"))
	if d.Text != "use the key “github” for git@github.com from git (iTerm)" {
		t.Errorf("log text: %q", d.Text)
	}
	if d.Prompt != "den Schlüssel „github“ für git@github.com aus git (iTerm) verwenden" {
		t.Errorf("dialog text: %q", d.Prompt)
	}
	f.vault.unlocked = false
	f.a.Approve(f.req("github"))
	if len(f.vault.reasons) != 1 || f.vault.reasons[0] != "den SSH-Tresor entsperren und den Schlüssel „github“ für git@github.com aus git (iTerm) verwenden" {
		t.Errorf("unlock text: %q", f.vault.reasons)
	}
	var notes []string
	au := &Audit{Approver: f.a, File: filepath.Join(t.TempDir(), "sign.log"), Log: quiet,
		Notify: func(_, text string) { notes = append(notes, text) }}
	req := f.req("prod")
	req.HostKey = nil
	au.Record(agent.Event{Request: req, Alg: "ssh-ed25519"})
	if len(notes) != 1 || !strings.Contains(notes[0], "unbekannter Host") {
		t.Errorf("notification: %q", notes)
	}
}
