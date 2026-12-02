package approve

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/agent"
)

type fakePrompter struct {
	mu      sync.Mutex
	reasons []string
	err     error
	delay   time.Duration
}

func (f *fakePrompter) Prompt(reason string) error {
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reasons = append(f.reasons, reason)
	return f.err
}

func (f *fakePrompter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reasons)
}

type fakeVault struct {
	unlocked bool
	reasons  []string
	err      error
}

func (v *fakeVault) Unlocked() bool { return v.unlocked }
func (v *fakeVault) Unlock(reason string) error {
	v.reasons = append(v.reasons, reason)
	if v.err != nil {
		return v.err
	}
	v.unlocked = true
	return nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func pubKey(t *testing.T) ssh.PublicKey {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	return s.PublicKey()
}

type fixture struct {
	a      *Approver
	prompt *fakePrompter
	vault  *fakeVault
	clock  *clock
	chain  []Proc
	host   ssh.PublicKey
}

func newFixture(t *testing.T, config string) *fixture {
	t.Helper()
	cfg, err := ParseConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		prompt: &fakePrompter{},
		vault:  &fakeVault{unlocked: true},
		clock:  &clock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)},
		chain: []Proc{
			{PID: 100, Name: "ssh", Path: "/usr/bin/ssh"},
			{PID: 99, Name: "git", Path: "/opt/homebrew/bin/git"},
			{PID: 98, Name: "zsh", Path: "/bin/zsh"},
			{PID: 97, Name: "iTerm2", Path: "/Applications/iTerm.app/Contents/MacOS/iTerm2"},
		},
		host: pubKey(t),
	}
	kh := filepath.Join(t.TempDir(), "known_hosts")
	os.WriteFile(kh, []byte("github.com "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(f.host)))+"\n"), 0o600)
	f.a = &Approver{
		Prompter:   f.prompt,
		Vault:      f.vault,
		Config:     cfg,
		KnownHosts: []string{kh},
		Chain:      func(int) []Proc { return f.chain },
		Now:        f.clock.now,
		Log:        quiet,
	}
	return f
}

func (f *fixture) req(key string) agent.Request {
	return agent.Request{Peer: agent.Peer{PID: 100}, Comment: key, Fingerprint: "SHA256:key-" + key, HostKey: f.host, User: "git"}
}

func TestDialogText(t *testing.T) {
	f := newFixture(t, "")
	if err := f.a.Approve(f.req("github")); err != nil {
		t.Fatal(err)
	}
	want := "use the key “github” for git@github.com from git (iTerm)"
	if f.prompt.reasons[0] != want {
		t.Fatalf("dialog:\n %q\nwant\n %q", f.prompt.reasons[0], want)
	}

	r := f.req("github")
	r.HostKey = nil
	r.User = ""
	f.a.Approve(r)
	if got := f.prompt.reasons[1]; !strings.Contains(got, "for an unknown host") {
		t.Errorf("without session-bind: %q", got)
	}
	r = f.req("github")
	r.HostKey = pubKey(t) // not in known_hosts
	f.a.Approve(r)
	if got := f.prompt.reasons[2]; !strings.Contains(got, "for git@host SHA256:") {
		t.Errorf("host without name: %q", got)
	}
	r = f.req("evil\x1b[2J‮")
	f.a.Approve(r)
	if got := f.prompt.reasons[3]; strings.ContainsAny(got, "\x1b‮") {
		t.Errorf("control characters in dialog: %q", got)
	}
}

func TestCacheWithinApproveFor(t *testing.T) {
	f := newFixture(t, "") // default 1m
	req := f.req("github")
	f.a.Approve(req)
	f.clock.advance(59 * time.Second)
	f.a.Approve(req)
	if f.prompt.count() != 1 {
		t.Fatalf("within one minute %d dialogs, want 1", f.prompt.count())
	}
	f.clock.advance(2 * time.Second)
	f.a.Approve(req)
	if f.prompt.count() != 2 {
		t.Fatalf("after expiry %d dialogs, want 2", f.prompt.count())
	}
}

func TestCacheIsPerProgramHostAndKey(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	f.a.Approve(f.req("github"))

	f.a.Approve(f.req("prod")) // different key
	other := f.req("github")
	other.HostKey = pubKey(t) // different host
	f.a.Approve(other)
	f.chain[1] = Proc{PID: 99, Name: "python3", Path: "/usr/bin/python3"} // different program
	f.a.Approve(f.req("github"))
	root := f.req("github")
	root.User = "root" // different user on the same host (review M4)
	f.a.Approve(root)

	if f.prompt.count() != 5 {
		t.Fatalf("%d dialogs, want 5 (every difference asks again)", f.prompt.count())
	}
}

func TestZeroMeansAlwaysAsk(t *testing.T) {
	f := newFixture(t, "host github.com\n  approve-for 0")
	f.a.Approve(f.req("github"))
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 2 {
		t.Fatalf("approve-for 0: %d dialogs, want 2", f.prompt.count())
	}
}

func TestDeniedIsNotCached(t *testing.T) {
	f := newFixture(t, "")
	f.prompt.err = errors.New("canceled")
	if err := f.a.Approve(f.req("github")); err == nil {
		t.Fatal("a denied dialog must refuse the approval")
	}
	f.prompt.err = nil
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 2 {
		t.Fatal("a denial must not end up in the cache")
	}
}

func TestClearAndDegraded(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	f.a.Approve(f.req("github"))
	f.a.Clear() // screen lock
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 2 {
		t.Fatal("after Clear it must ask again")
	}
	f.a.SetDegraded(true) // lock watcher not running: remember nothing
	f.a.Approve(f.req("github"))
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 4 {
		t.Fatalf("without lock watcher %d dialogs, want 4", f.prompt.count())
	}
}

// If the vault is locked, unlocking takes care of the approval: one dialog with the
// approval text instead of two (Touch ID for the approval, then for the Secure Enclave).
func TestLockedVaultUnlocksWithApprovalText(t *testing.T) {
	f := newFixture(t, "")
	f.vault.unlocked = false
	if err := f.a.Approve(f.req("github")); err != nil {
		t.Fatal(err)
	}
	if len(f.vault.reasons) != 1 || f.prompt.count() != 0 {
		t.Fatalf("unlocks %d, dialogs %d; want 1 and 0", len(f.vault.reasons), f.prompt.count())
	}
	// Option 1 (review M4): unlocking says explicitly that the whole vault opens.
	if !strings.HasPrefix(f.vault.reasons[0], "unlock the SSH vault and ") ||
		!strings.Contains(f.vault.reasons[0], "“github” for git@github.com") {
		t.Errorf("unlock text: %q", f.vault.reasons[0])
	}
	f.vault.unlocked = false
	f.vault.err = errors.New("canceled")
	if err := f.a.Approve(f.req("prod")); err == nil {
		t.Fatal("a failed unlock must refuse the approval")
	}
}

func TestConcurrentRequestsShareOneDialog(t *testing.T) {
	f := newFixture(t, "")
	f.prompt.delay = 50 * time.Millisecond
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); f.a.Approve(f.req("github")) }()
	}
	wg.Wait()
	if f.prompt.count() != 1 {
		t.Fatalf("%d concurrent dialogs, want 1 (the rest from the cache)", f.prompt.count())
	}
}

func TestAuditLogAndNotification(t *testing.T) {
	f := newFixture(t, "")
	logFile := filepath.Join(t.TempDir(), "sign.log")
	var notes []string
	au := &Audit{Approver: f.a, File: logFile, Notify: func(title, text string) {
		notes = append(notes, title+": "+text)
	}, Log: quiet}

	au.Record(agent.Event{Request: f.req("github"), Alg: "ssh-ed25519"})
	au.Record(agent.Event{Request: f.req("prod"), Err: errors.New("canceled")})

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d log lines", len(lines))
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{"result": "signed", "key": "github", "host": "github.com", "user": "git", "program": "git", "app": "iTerm"} {
		if first[k] != v {
			t.Errorf("log %s = %v, want %v", k, first[k], v)
		}
	}
	if !strings.Contains(lines[1], `"result":"denied"`) {
		t.Errorf("second line: %s", lines[1])
	}
	if fi, _ := os.Stat(logFile); fi.Mode().Perm() != 0o600 {
		t.Errorf("log permissions %v", fi.Mode().Perm())
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "github") || !strings.Contains(notes[0], "github.com") {
		t.Fatalf("notifications: %v (only after a successful signature)", notes)
	}

	f.a.Config.Notify = false
	au.Record(agent.Event{Request: f.req("github"), Alg: "ssh-ed25519"})
	if len(notes) != 1 {
		t.Fatal("notify no must turn off notifications")
	}
}

func TestLockWatcher(t *testing.T) {
	var log []string
	runs := 0
	ctx, cancel := context.WithCancel(context.Background())
	w := &LockWatcher{
		Start: func(_ context.Context, events func(string)) error {
			runs++
			if runs == 1 {
				events("ready")
				events("unlocked")
				events("locked")
				events("sleep")
				return errors.New("helper crashed")
			}
			cancel()
			return context.Canceled
		},
		OnLock:      func() { log = append(log, "lock") },
		SetDegraded: func(on bool) { log = append(log, map[bool]string{true: "safe", false: "normal"}[on]) },
		Log:         quiet,
		Backoff:     time.Millisecond,
	}
	w.Run(ctx)
	want := "safe normal lock lock safe lock safe safe lock"
	if got := strings.Join(log, " "); got != want {
		t.Fatalf("sequence:\n %s\nwant\n %s", got, want)
	}
}

func TestDegradedAccessor(t *testing.T) {
	f := newFixture(t, "")
	f.a.SetDegraded(true)
	if !f.a.Degraded() {
		t.Fatal("Degraded")
	}
}

func TestRecordExport(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sign.log")
	if err := RecordExport(file, "github", "SHA256:abc", false); err != nil {
		t.Fatal(err)
	}
	if err := RecordExport(file, "prod", "SHA256:def", true); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"result":"exported-unencrypted"`) ||
		!strings.Contains(lines[0], `"key":"github"`) || !strings.Contains(lines[1], `"result":"exported"`) {
		t.Fatalf("log: %v", lines)
	}
}

// The app only learns the number of approvals from state events, so the agent must announce
// when one expires; otherwise the app shows it as active forever.
func TestExpiryIsAnnounced(t *testing.T) {
	f := newFixture(t, "approve-for 2m")
	var timers []time.Duration
	var fire []func()
	f.a.AfterFunc = func(d time.Duration, fn func()) { timers = append(timers, d); fire = append(fire, fn) }
	expired := 0
	f.a.OnExpire = func() { expired++ }

	f.a.Approve(f.req("github"))
	f.a.Approve(f.req("github")) // cached: no second timer
	if len(timers) != 1 || timers[0] != 2*time.Minute {
		t.Fatalf("timers %v, want one of 2m", timers)
	}
	if f.a.Approvals() != 1 {
		t.Fatalf("approvals %d", f.a.Approvals())
	}
	f.clock.advance(2 * time.Minute)
	fire[0]()
	if expired != 1 || f.a.Approvals() != 0 {
		t.Fatalf("expired %d, approvals %d", expired, f.a.Approvals())
	}
	if len(f.a.cache) != 0 {
		t.Errorf("expired approvals stay in the cache: %v", f.a.cache)
	}

	f2 := newFixture(t, "approve-for 0")
	f2.a.AfterFunc = func(d time.Duration, fn func()) { t.Error("approve-for 0 needs no timer") }
	f2.a.Approve(f2.req("github"))
}
