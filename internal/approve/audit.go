package approve

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sshvault/internal/agent"
	"sshvault/internal/i18n"
)

// Audit writes every signature request to the local log and reports successful ones via
// notification (DESIGN.md, STRIDE “Repudiation”). A signature you did not trigger stands out.
type Audit struct {
	Approver *Approver
	File     string                   // ~/Library/Application Support/sshvault/sign.log
	Notify   func(title, text string) // nil = no notifications
	// Offer replaces Notify for a signature that no rule covers yet: a notification that can also
	// approve the tool from now on (the criteria of AllowFor). nil = always Notify.
	Offer   func(title, text string, allow Criteria)
	Publish func(LogLine) // nil = none; live events for the control socket
	Log     *slog.Logger
	mu      sync.Mutex
}

// LogLine is one line of sign.log (JSON lines).
type LogLine struct {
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
	// Paths of program and app (since 3 Dec 2026), so a rule can be made from the entry.
	ProgramPath string `json:"program_path,omitempty"`
	AppPath     string `json:"app_path,omitempty"`
	// Allow (not stored; filled when read and when published to the app) is the rule that
	// approves exactly this tool for this key and host (AllowFor).
	Allow *Criteria `json:"allow,omitempty"`
}

func (au *Audit) Record(ev agent.Event) {
	d := au.Approver.Describe(ev.Request)
	line := logLine(d, ev.Request)
	line.Time, line.Alg = time.Now().Format(time.RFC3339), ev.Alg
	if ev.Err != nil {
		line.Result = "denied"
		line.Error = ev.Err.Error()
	}
	au.write(line)
	if au.Publish != nil {
		line.Allow = AllowFor(line)
		au.Publish(line)
	}

	if ev.Err != nil || au.Notify == nil {
		return
	}
	if dec := au.Approver.decide(d, ev.Request); dec.Notify {
		lang := au.Approver.Lang
		target := line.Host
		if target == "" {
			target = i18n.T(lang, i18n.NoteUnknownHst)
			if line.HostFP != "" {
				target = shortFP(line.HostFP)
			}
		}
		text := i18n.T(lang, i18n.NoteSigned, line.Key, target, strings.TrimSuffix(line.Program+", "+line.App, ", "))
		if allow := AllowFor(line); au.Offer != nil && allow != nil && !dec.Ruled {
			au.Offer("sshvault", text, *allow)
		} else {
			au.Notify("sshvault", text)
		}
	}
}

// logLine describes a signed request; the caller adds time and algorithm.
func logLine(d Details, req agent.Request) LogLine {
	line := LogLine{
		Result:  "signed",
		Key:     printable(req.Comment),
		KeyFP:   req.Fingerprint,
		HostFP:  d.HostFP,
		User:    printable(req.User),
		Program: printable(d.Process.Program),
		App:     printable(d.Process.App),
		Chain:   printable(d.Process.String()),

		ProgramPath: printable(d.Process.ProgramPath),
		AppPath:     printable(d.Process.AppPath),
	}
	if len(d.HostNames) > 0 {
		line.Host = d.HostNames[0]
	}
	return line
}

func (au *Audit) write(line LogLine) {
	raw, err := json.Marshal(line)
	if err != nil {
		return
	}
	au.mu.Lock()
	defer au.mu.Unlock()
	f, err := os.OpenFile(au.File, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		au.Log.Warn("signature log not writable", "err", err)
		return
	}
	defer f.Close()
	f.Write(append(raw, '\n'))
}

// NotifyMacOS shows a notification via osascript. Title and text are passed as arguments,
// not in the script text: no AppleScript injection through key names.
// Runs in the background so the signature does not wait for the notification.
func NotifyMacOS(title, text string) {
	go exec.Command("/usr/bin/osascript",
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		title, text).Run()
}

// RecordExport logs a private-key export from the CLI to sign.log, so that an export you did
// not trigger stands out just like an unexpected signature.
func RecordExport(file, keyName, keyFP string, encrypted bool) error {
	result := "exported"
	if !encrypted {
		result = "exported-unencrypted"
	}
	return RecordAction(file, result, keyName, keyFP, Caller())
}

// RecordAction logs a sensitive CLI action (export, pairing approval, recovery, rotation,
// device removal, reset) to sign.log with the program that asked for it (review after M6).
func RecordAction(file, result, subject, fingerprint string, caller Description) error {
	raw, err := json.Marshal(actionLine(result, subject, fingerprint, caller))
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	return err
}

func actionLine(result, subject, fingerprint string, caller Description) LogLine {
	program := printable(caller.Requester())
	return LogLine{
		Time: time.Now().Format(time.RFC3339), Result: result, Key: printable(subject), KeyFP: fingerprint,
		Program: program, App: printable(caller.App), Chain: printable(caller.String()),
	}
}

// ClearLog empties sign.log down to one line "log-cleared" with the program that asked for
// it: a cleared log you did not expect stands out like an unexpected signature. The new file
// replaces the old one in one rename, so the agent (which opens the file for every line)
// appends to the new one and the log is never empty without the marker.
func ClearLog(file string, caller Description) error {
	raw, err := json.Marshal(actionLine("log-cleared", "", "", caller))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".sign.log-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

// ReadLog returns the last n entries of sign.log (all for n <= 0), oldest first. A missing
// file reads as empty; lines that are not valid JSON are skipped.
func ReadLog(file string, n int) ([]LogLine, error) {
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lines []LogLine
	for _, l := range bytes.Split(raw, []byte("\n")) {
		var line LogLine
		if len(bytes.TrimSpace(l)) == 0 || json.Unmarshal(l, &line) != nil {
			continue
		}
		line.Allow = AllowFor(line) // computed, never taken from the file
		lines = append(lines, line)
	}
	if n > 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}
