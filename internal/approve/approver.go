// Package approve entscheidet über Signaturen (DESIGN.md, „Ablauf einer Freigabe“):
// Wer fragt (Elternkette), für welchen Host (session-bind + known_hosts), wie lange eine
// Freigabe gilt (Config), und holt die Freigabe per Touch ID.
package approve

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/agent"
)

// Prompter zeigt den Touch-ID-Dialog (Swift-Helfer: sshvault-se prompt).
type Prompter interface {
	Prompt(reason string) error
}

// Vault ist der Tresor aus Sicht der Freigabe. Ist er gesperrt, entsperrt Unlock ihn mit
// dem Freigabetext: ein Dialog für Freigabe und Secure Enclave zugleich.
type Vault interface {
	Unlocked() bool
	Unlock(reason string) error
}

type Approver struct {
	Prompter   Prompter
	Vault      Vault
	Config     *Config
	KnownHosts []string
	Chain      func(pid int) []Proc // Standard: ProcessChain
	Now        func() time.Time
	Log        *slog.Logger

	mu       sync.Mutex // ein Dialog zur Zeit; gleichzeitige Anfragen warten und nutzen den Cache
	cache    map[string]time.Time
	degraded bool
}

// Details beschreibt eine Anfrage für Dialog, Cache und Log.
type Details struct {
	Process   Description
	HostNames []string
	HostFP    string
	Text      string // Satzrest nach „„sshvault-se“ möchte …“ (M0)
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
	target := "einen unbekannten Host"
	switch {
	case len(d.HostNames) > 0:
		target = d.HostNames[0]
	case d.HostFP != "":
		target = "Host " + shortFP(d.HostFP)
	}
	if req.User != "" && req.HostKey != nil {
		target = req.User + "@" + target
	}
	d.Text = printable(fmt.Sprintf("für %s den Schlüssel „%s“ für %s verwenden", program, req.Comment, target))
	return d
}

func (a *Approver) Approve(req agent.Request) error {
	d := a.Describe(req)
	ttl := a.Config.ApproveForRequest(d.HostNames, d.HostFP, req.Comment)
	key := strings.Join([]string{req.Fingerprint, d.HostFP, req.User, d.Process.ProgramPath, d.Process.AppPath}, "\x00")

	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if until, ok := a.cache[key]; ok && now.Before(until) && !a.degraded {
		a.Log.Info("freigegeben (Cache)", "text", d.Text, "bis", until.Format(time.TimeOnly))
		return nil
	}

	var err error
	if a.Vault != nil && !a.Vault.Unlocked() {
		// Eigener, erkennbarer Text fürs Entsperren (Option 1 aus dem Review nach M4): Er kommt
		// nur einmal nach jeder Sperre. Kein Schutz gegen einen Angreifer, der selbst einen
		// harmlosen Freigabetext zeigt, aber ein Hinweis für den, der darauf achtet.
		err = a.Vault.Unlock("den SSH-Tresor entsperren und " + d.Text)
	} else {
		err = a.Prompter.Prompt(d.Text)
	}
	if err != nil {
		a.Log.Info("nicht freigegeben", "text", d.Text, "err", err)
		return err
	}
	if ttl > 0 && !a.degraded {
		if a.cache == nil {
			a.cache = map[string]time.Time{}
		}
		a.cache[key] = a.now().Add(ttl)
	}
	a.Log.Info("freigegeben", "text", d.Text, "kette", d.Process.String(), "gilt", ttl)
	return nil
}

// Clear verwirft alle Freigaben (Bildschirmsperre, Ruhezustand).
func (a *Approver) Clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cache = nil
}

// SetDegraded schaltet den Cache ab, solange Sperre und Ruhezustand nicht überwacht werden.
func (a *Approver) SetDegraded(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.degraded = on
	if on {
		a.cache = nil
	}
}

// Degraded meldet den sicheren Modus (Sperr-Überwachung läuft nicht).
func (a *Approver) Degraded() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.degraded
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

// printable ersetzt Steuer- und Bidi-Zeichen: Namen stammen aus iCloud und Prozesspfaden.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}
