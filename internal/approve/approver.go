// Package approve decides on signatures (DESIGN.md, “Flow of an approval”):
// who is asking (process chain), for which host (session-bind + known_hosts), how long an
// approval stays valid (Config), and obtains the approval via Touch ID.
package approve

import (
	"crypto/hmac"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/agent"
	"sshvault/internal/i18n"
)

// Prompter shows the Touch ID dialog (Swift helper: sshvault-se prompt).
type Prompter interface {
	Prompt(reason string) error
}

// Vault is the vault as seen by the approval. If it is locked, Unlock unlocks it with
// the approval text: one dialog for both the approval and the Secure Enclave.
type Vault interface {
	Unlocked() bool
	Unlock(reason string) error
}

type Approver struct {
	Prompter   Prompter
	Vault      Vault
	Config     *Config // initial configuration; SetConfig replaces it at runtime
	KnownHosts []string
	Chain      func(pid int) []Proc // default: ProcessChain
	Now        func() time.Time
	Log        *slog.Logger
	Lang       string // language of the dialog texts (i18n); "" = English
	// OnExpire runs (without locks) when a remembered approval has run out, so the agent can
	// announce the new count: nothing else happens at that moment that would.
	OnExpire  func()
	AfterFunc func(time.Duration, func()) // default: time.AfterFunc; replaced in tests
	// ConfigMAC computes the MAC that confirms an until-lock rule (vault.Keys.ConfigMAC); ok is
	// false while the vault is locked. Without it, until-lock counts as MaxApproveFor.
	ConfigMAC func(data []byte) (mac []byte, ok bool)
	// VerifiedName returns the key's name from the verified manifest. Before an unlock the name
	// in the request comes from unauthenticated data: rules must not trust it.
	VerifiedName func(fingerprint string) (name string, ok bool)

	// dialog serializes approvals: one dialog at a time, concurrent requests wait and then use
	// the cache. mu only guards the state below and is never held during a dialog, so status
	// queries (control socket) and Clear never wait for Touch ID.
	dialog   sync.Mutex
	mu       sync.Mutex
	cache    map[string]time.Time
	degraded bool
	epoch    uint64 // incremented by Clear and safe mode; an approval from an older epoch is not stored
}

// CurrentConfig returns the configuration in effect.
func (a *Approver) CurrentConfig() *Config {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Config
}

// SetConfig replaces the configuration (reload-config); it applies to the next request.
// Remembered approvals keep their expiry.
func (a *Approver) SetConfig(c *Config) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Config = c
}

// Approvals counts the remembered approvals that have not expired.
func (a *Approver) Approvals() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	n := 0
	for _, until := range a.cache {
		if now.Before(until) {
			n++
		}
	}
	return n
}

// Details describes a request for dialog, cache and log.
type Details struct {
	Process   Description
	HostNames []string
	HostFP    string
	Text      string // English, for logs: rest of the sentence after “sshvault” wants to …
	Prompt    string // the same in the dialog language (Approver.Lang)
}

func (a *Approver) Describe(req agent.Request) Details {
	chainFn := a.Chain
	if chainFn == nil {
		chainFn = func(pid int) []Proc { return ProcessChain(pid, 12) }
	}
	d := Details{Process: Describe(chainFn(req.Peer.PID))}
	if req.HostKey != nil {
		d.HostFP = ssh.FingerprintSHA256(req.HostKey)
		d.HostNames = HostNames(req.HostKey, a.KnownHosts...)
	}
	program := d.Process.Program
	if d.Process.App != "" && d.Process.App != program {
		program += " (" + d.Process.App + ")"
	}
	text := func(lang string) string {
		target := i18n.T(lang, i18n.UnknownHost)
		switch {
		case len(d.HostNames) > 0:
			target = d.HostNames[0]
		case d.HostFP != "":
			target = i18n.T(lang, i18n.HostFP, shortFP(d.HostFP))
		}
		if req.User != "" && req.HostKey != nil {
			target = req.User + "@" + target
		}
		return printable(i18n.T(lang, i18n.UseKey, req.Comment, target, program))
	}
	d.Text = text("en")
	d.Prompt = text(a.Lang)
	return d
}

func (a *Approver) Approve(req agent.Request) error {
	d := a.Describe(req)
	key := strings.Join([]string{req.Fingerprint, d.HostFP, req.User, d.Process.ProgramPath, d.Process.AppPath}, "\x00")

	a.dialog.Lock()
	defer a.dialog.Unlock()
	a.mu.Lock()
	until, cached := a.cache[key]
	cached = cached && a.now().Before(until) && !a.degraded
	epoch := a.epoch
	a.mu.Unlock()
	if cached {
		a.Log.Info("approved (cached)", "text", d.Text, "until", until.Format(time.TimeOnly))
		return nil
	}

	var err error
	if a.Vault != nil && !a.Vault.Unlocked() {
		// Distinct, recognisable text for unlocking (option 1 from the review after M4): it only
		// appears once after each screen lock. No protection against an attacker who shows a
		// harmless approval text himself, but a hint for anyone paying attention.
		err = a.Vault.Unlock(i18n.T(a.Lang, i18n.UnlockAnd, d.Prompt))
	} else {
		err = a.Prompter.Prompt(d.Prompt)
	}
	if err != nil {
		a.Log.Info("not approved", "text", d.Text, "err", err)
		return err
	}
	// The rules are read after the dialog: the first approval after a lock unlocks the vault in
	// it, and only then can the key name be verified and an until-lock rule be confirmed.
	dec := a.decide(d, req)
	ttl := dec.ApproveFor
	if len(dec.Unconfirmed) > 0 {
		a.Log.Warn("until-lock not confirmed, counts as the upper limit; run sshvault config --confirm", "rules", dec.Unconfirmed, "approve_for", ttl)
	}
	a.mu.Lock()
	// Not remembered if the screen was locked (or safe mode began) while the dialog was open.
	if ttl > 0 && !a.degraded && a.epoch == epoch {
		if a.cache == nil {
			a.cache = map[string]time.Time{}
		}
		if ttl == UntilLock {
			a.cache[key] = untilLock // Clear (screen lock, sleep) ends it
		} else {
			a.cache[key] = a.now().Add(ttl)
			a.afterFunc(ttl, a.expire)
		}
	}
	a.mu.Unlock()
	validFor := any(ttl)
	if ttl == UntilLock {
		validFor = "until-lock"
	}
	a.Log.Info("approved", "text", d.Text, "chain", d.Process.String(), "valid_for", validFor)
	return nil
}

// untilLock is the expiry of an until-lock approval: never, only Clear removes it.
var untilLock = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// decide applies the rules to a request: with the verified key name, and until-lock only for
// rules whose confirmation the unlocked vault accepts.
func (a *Approver) decide(d Details, req agent.Request) Decision {
	name := req.Comment
	if a.VerifiedName != nil {
		verified, ok := a.VerifiedName(req.Fingerprint)
		if !ok {
			verified = "" // not in the verified manifest: no key rule applies
		}
		name = verified
	}
	confirmed := func(id string, mac []byte) bool {
		if a.ConfigMAC == nil {
			return false
		}
		want, ok := a.ConfigMAC(ConfirmationData(id))
		return ok && hmac.Equal(want, mac)
	}
	return a.CurrentConfig().Decide(Target{HostNames: d.HostNames, HostFP: d.HostFP, Key: name, Process: d.Process}, confirmed)
}

// Clear drops all approvals (screen lock, sleep).
func (a *Approver) Clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cache = nil
	a.epoch++
}

// SetDegraded turns off the cache while screen lock and sleep are not being watched.
func (a *Approver) SetDegraded(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.degraded = on
	if on {
		a.cache = nil
		a.epoch++
	}
}

// Degraded reports safe mode (lock watcher not running).
func (a *Approver) Degraded() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.degraded
}

func (a *Approver) afterFunc(d time.Duration, fn func()) {
	if a.AfterFunc != nil {
		a.AfterFunc(d, fn)
		return
	}
	time.AfterFunc(d, fn)
}

// expire drops approvals that have run out and announces it. A timer from before Clear finds
// nothing to drop; announcing the unchanged state again is harmless.
func (a *Approver) expire() {
	a.mu.Lock()
	now := a.now()
	for k, until := range a.cache {
		if !now.Before(until) {
			delete(a.cache, k)
		}
	}
	a.mu.Unlock()
	if a.OnExpire != nil {
		a.OnExpire()
	}
}

func (a *Approver) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func shortFP(fp string) string {
	if len(fp) > 19 {
		return fp[:19] + "…"
	}
	return fp
}

// printable replaces control and bidi characters: names come from iCloud and process paths.
// Printable replaces control and bidi characters (for names in dialogs and logs).
func Printable(s string) string { return printable(s) }

// Caller describes the process chain that started this process (the CLI's requester).
func Caller() Description { return Describe(ProcessChain(os.Getppid(), 12)) }

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}
