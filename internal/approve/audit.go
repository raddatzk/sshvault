package approve

import (
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"sshvault/internal/agent"
)

// Audit schreibt jede Signaturanfrage ins lokale Log und meldet erfolgreiche per Mitteilung
// (DESIGN.md, STRIDE „Repudiation“). Eine Signatur, die du nicht ausgelöst hast, fällt so auf.
type Audit struct {
	Approver *Approver
	File     string                   // ~/Library/Application Support/sshvault/sign.log
	Notify   func(title, text string) // nil = keine Mitteilungen
	Log      *slog.Logger
	mu       sync.Mutex
}

type auditLine struct {
	Time    string `json:"time"`
	Result  string `json:"result"`
	Key     string `json:"key"`
	KeyFP   string `json:"key_fp"`
	Host    string `json:"host,omitempty"`
	HostFP  string `json:"host_fp,omitempty"`
	User    string `json:"user,omitempty"`
	Program string `json:"program"`
	App     string `json:"app,omitempty"`
	Chain   string `json:"chain"`
	Alg     string `json:"alg,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (au *Audit) Record(ev agent.Event) {
	d := au.Approver.Describe(ev.Request)
	line := auditLine{
		Time:    time.Now().Format(time.RFC3339),
		Result:  "signiert",
		Key:     printable(ev.Request.Comment),
		KeyFP:   ev.Request.Fingerprint,
		HostFP:  d.HostFP,
		User:    printable(ev.Request.User),
		Program: printable(d.Process.Program),
		App:     printable(d.Process.App),
		Chain:   printable(d.Process.String()),
		Alg:     ev.Alg,
	}
	if len(d.HostNames) > 0 {
		line.Host = d.HostNames[0]
	}
	if ev.Err != nil {
		line.Result = "abgelehnt"
		line.Error = ev.Err.Error()
	}
	au.write(line)

	if ev.Err == nil && au.Notify != nil && au.Approver.Config.Notify {
		target := line.Host
		if target == "" {
			target = "unbekannter Host"
			if line.HostFP != "" {
				target = shortFP(line.HostFP)
			}
		}
		text := line.Key + " → " + target + " (" + strings.TrimSuffix(line.Program+", "+line.App, ", ") + ")"
		au.Notify("sshvault", text)
	}
}

func (au *Audit) write(line auditLine) {
	raw, err := json.Marshal(line)
	if err != nil {
		return
	}
	au.mu.Lock()
	defer au.mu.Unlock()
	f, err := os.OpenFile(au.File, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		au.Log.Warn("Signatur-Log nicht schreibbar", "err", err)
		return
	}
	defer f.Close()
	f.Write(append(raw, '\n'))
}

// NotifyMacOS zeigt eine Mitteilung über osascript. Titel und Text gehen als Argumente
// hinein, nicht in den Skripttext: keine AppleScript-Injektion über Schlüsselnamen.
// Läuft im Hintergrund, damit die Signatur nicht auf die Mitteilung wartet.
func NotifyMacOS(title, text string) {
	go exec.Command("/usr/bin/osascript",
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		title, text).Run()
}
