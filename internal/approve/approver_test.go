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
	want := "für git (iTerm) den Schlüssel „github“ für git@github.com verwenden"
	if f.prompt.reasons[0] != want {
		t.Fatalf("Dialog:\n %q\nerwartet\n %q", f.prompt.reasons[0], want)
	}

	r := f.req("github")
	r.HostKey = nil
	r.User = ""
	f.a.Approve(r)
	if got := f.prompt.reasons[1]; !strings.Contains(got, "einen unbekannten Host") {
		t.Errorf("ohne session-bind: %q", got)
	}
	r = f.req("github")
	r.HostKey = pubKey(t) // nicht in known_hosts
	f.a.Approve(r)
	if got := f.prompt.reasons[2]; !strings.Contains(got, "für git@Host SHA256:") {
		t.Errorf("Host ohne Namen: %q", got)
	}
	r = f.req("evil\x1b[2J‮")
	f.a.Approve(r)
	if got := f.prompt.reasons[3]; strings.ContainsAny(got, "\x1b‮") {
		t.Errorf("Steuerzeichen im Dialog: %q", got)
	}
}

func TestCacheWithinApproveFor(t *testing.T) {
	f := newFixture(t, "") // Standard 1m
	req := f.req("github")
	f.a.Approve(req)
	f.clock.advance(59 * time.Second)
	f.a.Approve(req)
	if f.prompt.count() != 1 {
		t.Fatalf("innerhalb einer Minute %d Dialoge, erwartet 1", f.prompt.count())
	}
	f.clock.advance(2 * time.Second)
	f.a.Approve(req)
	if f.prompt.count() != 2 {
		t.Fatalf("nach Ablauf %d Dialoge, erwartet 2", f.prompt.count())
	}
}

func TestCacheIsPerProgramHostAndKey(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	f.a.Approve(f.req("github"))

	f.a.Approve(f.req("prod")) // anderer Schlüssel
	other := f.req("github")
	other.HostKey = pubKey(t) // anderer Host
	f.a.Approve(other)
	f.chain[1] = Proc{PID: 99, Name: "python3", Path: "/usr/bin/python3"} // anderes Programm
	f.a.Approve(f.req("github"))
	root := f.req("github")
	root.User = "root" // anderer Benutzer auf demselben Host (Review M4)
	f.a.Approve(root)

	if f.prompt.count() != 5 {
		t.Fatalf("%d Dialoge, erwartet 5 (jede Abweichung fragt neu)", f.prompt.count())
	}
}

func TestZeroMeansAlwaysAsk(t *testing.T) {
	f := newFixture(t, "host github.com\n  approve-for 0")
	f.a.Approve(f.req("github"))
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 2 {
		t.Fatalf("approve-for 0: %d Dialoge, erwartet 2", f.prompt.count())
	}
}

func TestDeniedIsNotCached(t *testing.T) {
	f := newFixture(t, "")
	f.prompt.err = errors.New("abgebrochen")
	if err := f.a.Approve(f.req("github")); err == nil {
		t.Fatal("abgelehnter Dialog muss die Freigabe verweigern")
	}
	f.prompt.err = nil
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 2 {
		t.Fatal("eine Ablehnung darf nicht im Cache landen")
	}
}

func TestClearAndDegraded(t *testing.T) {
	f := newFixture(t, "approve-for 5m")
	f.a.Approve(f.req("github"))
	f.a.Clear() // Bildschirmsperre
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 2 {
		t.Fatal("nach Clear muss erneut gefragt werden")
	}
	f.a.SetDegraded(true) // Sperr-Überwachung läuft nicht: nichts merken
	f.a.Approve(f.req("github"))
	f.a.Approve(f.req("github"))
	if f.prompt.count() != 4 {
		t.Fatalf("ohne Sperr-Überwachung %d Dialoge, erwartet 4", f.prompt.count())
	}
}

// Ist der Tresor gesperrt, erledigt das Entsperren die Freigabe: ein Dialog mit dem
// Freigabetext statt zweier (Touch ID für die Freigabe, dann für die Secure Enclave).
func TestLockedVaultUnlocksWithApprovalText(t *testing.T) {
	f := newFixture(t, "")
	f.vault.unlocked = false
	if err := f.a.Approve(f.req("github")); err != nil {
		t.Fatal(err)
	}
	if len(f.vault.reasons) != 1 || f.prompt.count() != 0 {
		t.Fatalf("Entsperren %d, Dialoge %d; erwartet 1 und 0", len(f.vault.reasons), f.prompt.count())
	}
	// Option 1 (Review M4): Das Entsperren sagt ausdrücklich, dass der ganze Tresor aufgeht.
	if !strings.HasPrefix(f.vault.reasons[0], "den SSH-Tresor entsperren und ") ||
		!strings.Contains(f.vault.reasons[0], "„github“ für git@github.com") {
		t.Errorf("Entsperr-Text: %q", f.vault.reasons[0])
	}
	f.vault.unlocked = false
	f.vault.err = errors.New("abgebrochen")
	if err := f.a.Approve(f.req("prod")); err == nil {
		t.Fatal("fehlgeschlagenes Entsperren muss die Freigabe verweigern")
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
		t.Fatalf("%d gleichzeitige Dialoge, erwartet 1 (der Rest aus dem Cache)", f.prompt.count())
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
	au.Record(agent.Event{Request: f.req("prod"), Err: errors.New("abgebrochen")})

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d Logzeilen", len(lines))
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{"result": "signiert", "key": "github", "host": "github.com", "user": "git", "program": "git", "app": "iTerm"} {
		if first[k] != v {
			t.Errorf("Log %s = %v, erwartet %v", k, first[k], v)
		}
	}
	if !strings.Contains(lines[1], `"result":"abgelehnt"`) {
		t.Errorf("zweite Zeile: %s", lines[1])
	}
	if fi, _ := os.Stat(logFile); fi.Mode().Perm() != 0o600 {
		t.Errorf("Log-Rechte %v", fi.Mode().Perm())
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "github") || !strings.Contains(notes[0], "github.com") {
		t.Fatalf("Mitteilungen: %v (nur nach erfolgreicher Signatur)", notes)
	}

	f.a.Config.Notify = false
	au.Record(agent.Event{Request: f.req("github"), Alg: "ssh-ed25519"})
	if len(notes) != 1 {
		t.Fatal("notify no muss Mitteilungen abschalten")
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
				return errors.New("Helfer abgestürzt")
			}
			cancel()
			return context.Canceled
		},
		OnLock:      func() { log = append(log, "lock") },
		SetDegraded: func(on bool) { log = append(log, map[bool]string{true: "sicher", false: "normal"}[on]) },
		Log:         quiet,
		Backoff:     time.Millisecond,
	}
	w.Run(ctx)
	want := "sicher normal lock lock sicher lock sicher sicher lock"
	if got := strings.Join(log, " "); got != want {
		t.Fatalf("Ablauf:\n %s\nerwartet\n %s", got, want)
	}
}

func TestDegradedAccessor(t *testing.T) {
	f := newFixture(t, "")
	f.a.SetDegraded(true)
	if !f.a.Degraded() {
		t.Fatal("Degraded")
	}
}
