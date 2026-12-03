package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"sshvault/internal/approve"
	"sshvault/internal/control"
	"sshvault/internal/i18n"
	"sshvault/internal/sshconfig"
	"sshvault/internal/vault"
)

func (e *env) configFile() string { return filepath.Join(e.home, "config") }

// sshvault config [--json] [--set-json] [--confirm]
//
// Shows the approval settings or replaces them with JSON from stdin (the app's Settings). The
// file is written in canonical form and the running agent reloads it. until-lock rules need a
// confirmation with the vault key (config.mac, DESIGN.md "Approval rules"): --set-json asks for
// new ones, --confirm for all of them (after editing the file by hand or a key rotation).
func cmdConfig(args []string) error {
	fs := newFlags("config")
	asJSON := fs.Bool("json", false, "machine-readable output")
	setJSON := fs.Bool("set-json", false, "replace the settings with JSON read from stdin (same fields as --json)")
	confirm := fs.Bool("confirm", false, "confirm the until-lock rules with Touch ID")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	if *setJSON {
		dec := json.NewDecoder(io.LimitReader(os.Stdin, 64*1024))
		dec.DisallowUnknownFields()
		var j approve.ConfigJSON
		if err := dec.Decode(&j); err != nil {
			return fmt.Errorf("sshvault config: invalid JSON: %w", err)
		}
		cfg, err := approve.ConfigFromJSON(j)
		if err != nil {
			return fmt.Errorf("sshvault config: %w", err)
		}
		if err := saveConfig(e, cfg, false, true); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Wrote %s\n", e.configFile())
		return nil
	}
	cfg, err := approve.LoadConfig(e.configFile())
	if err != nil {
		return err
	}
	if *confirm {
		if len(cfg.UntilLockRules()) == 0 {
			fmt.Printf("No until-lock rules in %s.\n", e.configFile())
			return nil
		}
		// The file stays as written by hand, comments included.
		if err := saveConfig(e, cfg, true, false); err != nil {
			return err
		}
		fmt.Printf("Confirmed: %s\n", strings.Join(cfg.UntilLockRules(), ", "))
		return nil
	}
	if *asJSON {
		return printJSON(cfg.JSON())
	}
	fmt.Printf("# %s\n%s", e.configFile(), cfg.Format())
	if missing := unconfirmed(cfg); len(missing) > 0 {
		fmt.Fprintf(os.Stderr, "\nNot confirmed yet, counts as %v until then: %s\nConfirm with: sshvault config --confirm\n",
			approve.MaxApproveFor, strings.Join(missing, ", "))
	}
	return nil
}

// readable lists rules for a dialog: “key veyq-ro host github.com app Claude program git; …”.
func readable(ids []string) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strings.TrimPrefix(id, "match ")
	}
	return strings.Join(out, "; ")
}

// unconfirmed lists the until-lock rules without an entry in config.mac. Whether an entry is
// valid only the vault key can tell (the agent checks it).
func unconfirmed(cfg *approve.Config) []string {
	var out []string
	for _, id := range cfg.UntilLockRules() {
		if _, ok := cfg.Confirmations[id]; !ok {
			out = append(out, id)
		}
	}
	return out
}

// saveConfig writes the settings and config.mac and makes the agent reload them. until-lock
// rules without a confirmation (all of them with again) need one Touch ID dialog that names
// them; if it is cancelled, nothing is written. Confirmations of rules that are gone are dropped.
// Without writeRules only config.mac is written.
func saveConfig(e *env, cfg *approve.Config, again, writeRules bool) error {
	old, err := approve.LoadConfirmations(e.configFile())
	if err != nil {
		old = map[string][]byte{} // replaced below
	}
	ids := cfg.UntilLockRules()
	macs := map[string][]byte{}
	var missing []string
	for _, id := range ids {
		if mac, ok := old[id]; ok && !again {
			macs[id] = mac
		} else {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		v, err := e.existingVault()
		if err != nil {
			return err
		}
		u, err := v.Unlock(dialog(i18n.AllowUntilLock, readable(missing)))
		if err != nil {
			return fmt.Errorf("sshvault config: until-lock not confirmed, nothing written: %w", err)
		}
		// All of them: after a rotation the old confirmations no longer count.
		for _, id := range ids {
			macs[id] = u.ConfigMAC(approve.ConfirmationData(id))
		}
		u.Close()
	}
	if writeRules {
		if err := vault.WriteFileAtomic(e.configFile(), []byte(cfg.Format())); err != nil {
			return err
		}
	}
	if err := approve.WriteConfirmations(e.configFile(), macs); err != nil {
		return err
	}
	if len(missing) > 0 {
		recordAction(e, "until-lock-allowed", strings.Join(missing, ", "), "", note(i18n.NoteUntilLock, readable(missing)))
	}
	if _, err := control.Reload(e.controlSocket()); err != nil && !errors.Is(err, control.ErrNotRunning) {
		return fmt.Errorf("sshvault config: written, but the agent did not reload it: %w", err)
	}
	return nil
}

// passphraseFrom reads one line from r (the app's pipe) for --passphrase-stdin. Only the line
// end is removed; an empty line means "no passphrase", a closed pipe is an error.
func passphraseFrom(r io.Reader) ([]byte, error) {
	br := bufio.NewReaderSize(r, 4096)
	line, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		clear(line)
		return nil, errors.New("sshvault: passphrase too long")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if errors.Is(err, io.EOF) && len(line) == 0 {
		return nil, errors.New("sshvault: no passphrase on stdin")
	}
	pass := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
	out := append([]byte(nil), pass...)
	clear(line)
	return out, nil
}

func sshConfigState(e *env) sshConfigJSON {
	home, _ := os.UserHomeDir()
	dir, _ := sshConfigPaths(e)
	st := sshConfigJSON{File: filepath.Join(dir, "config")}
	if _, err := os.Stat(st.File); err == nil {
		st.Exists = true
	}
	st.Included, _ = sshconfig.Included(filepath.Join(home, ".ssh", "config"), st.File, home)
	return st
}
