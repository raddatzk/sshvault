package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sshvault/internal/approve"
	"sshvault/internal/control"
	"sshvault/internal/enclave"
	"sshvault/internal/i18n"
	"sshvault/internal/vault"
)

func (e *env) controlSocket() string { return filepath.Join(e.home, "control.sock") }

// agentBackend is the running agent as the control socket sees it.
type agentBackend struct {
	state      control.State // fixed fields: version, pid, since, socket, vault
	keys       *vault.Keys
	approver   *approve.Approver
	configFile string
	lock       func()
}

func (b *agentBackend) State() control.State {
	st := b.state
	st.Unlocked = b.keys.Unlocked()
	st.SafeMode = b.approver.Degraded()
	st.Active = b.approver.Active()
	st.Approvals = len(st.Active)
	return st
}

func (b *agentBackend) Lock() { b.lock() }

func (b *agentBackend) ReloadConfig() error {
	cfg, err := approve.LoadConfig(b.configFile)
	if err != nil {
		return err
	}
	b.approver.SetConfig(cfg)
	return nil
}

// agentState asks the running agent; nil if none is running.
func agentState(e *env) (*control.State, error) {
	st, err := control.Status(e.controlSocket())
	if errors.Is(err, control.ErrNotRunning) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

func describeAgent(st *control.State) string {
	if st == nil {
		return "not running"
	}
	parts := []string{"locked"}
	if st.Unlocked {
		parts[0] = "unlocked"
	}
	if st.SafeMode {
		parts = append(parts, "safe mode (lock watcher not running)")
	}
	if st.Approvals > 0 {
		parts = append(parts, fmt.Sprintf("%d active approvals", st.Approvals))
	}
	return fmt.Sprintf("running (pid %d, %s), %s", st.PID, st.Version, strings.Join(parts, ", "))
}

// sshvault lock: drop approvals and the vault key in the running agent.
func cmdLock(args []string) error {
	fs := newFlags("lock")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	st, err := control.Lock(e.controlSocket())
	if err != nil {
		return err
	}
	fmt.Printf("Locked: approvals and vault key dropped. Agent %s\n", describeAgent(&st))
	return nil
}

// sshvault test-notification: shows a notice the way signatures are shown. The first one asks
// macOS for permission to show notifications.
func cmdTestNotification(args []string) error {
	fs := newFlags("test-notification")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	text := note(i18n.NoteTest)
	switch err := e.helper.Notify("", text, transientNotice); {
	case err == nil:
		fmt.Println("Shown as sshvault; it is removed from Notification Center after a few seconds.")
	case errors.Is(err, enclave.ErrNotificationsOff):
		return errors.New("sshvault: notifications are turned off for sshvault (System Settings → Notifications → sshvault)")
	case errors.Is(err, enclave.ErrNoNotifications):
		approve.NotifyMacOS("sshvault", text)
		time.Sleep(time.Second) // osascript runs in the background
		fmt.Println("Shown via osascript (this build's helper is not inside the app bundle); macOS lists it under Script Editor.")
	default:
		return err
	}
	return nil
}

// sshvault log: the signature log (sign.log).
func cmdLog(args []string) error {
	fs := newFlags("log")
	n := fs.Int("n", 20, "number of entries, 0 = all")
	asJSON := fs.Bool("json", false, "machine-readable output")
	clearLog := fs.Bool("clear", false, "empty the log; one line records who cleared it")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	if *clearLog {
		if err := approve.ClearLog(filepath.Join(e.home, "sign.log"), approve.Caller()); err != nil {
			return err
		}
		e.notify("sshvault", note(i18n.NoteLogClear), false)
		fmt.Println("Activity log cleared.")
		return nil
	}
	lines, err := approve.ReadLog(filepath.Join(e.home, "sign.log"), *n)
	if err != nil {
		return err
	}
	if *asJSON {
		if lines == nil {
			lines = []approve.LogLine{}
		}
		return printJSON(lines)
	}
	printLog(os.Stdout, lines)
	return nil
}
