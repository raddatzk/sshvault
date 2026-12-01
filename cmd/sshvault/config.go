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

	"sshvault/internal/approve"
	"sshvault/internal/control"
	"sshvault/internal/sshconfig"
	"sshvault/internal/vault"
)

func (e *env) configFile() string { return filepath.Join(e.home, "config") }

// sshvault config [--json] [--set-json]
//
// Shows the approval settings or replaces them with JSON from stdin (the app's Settings). The
// file is written in canonical form and the running agent reloads it.
func cmdConfig(args []string) error {
	fs := newFlags("config")
	asJSON := fs.Bool("json", false, "machine-readable output")
	setJSON := fs.Bool("set-json", false, "replace the settings with JSON read from stdin (same fields as --json)")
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
		if err := vault.WriteFileAtomic(e.configFile(), []byte(cfg.Format())); err != nil {
			return err
		}
		if _, err := control.Reload(e.controlSocket()); err != nil && !errors.Is(err, control.ErrNotRunning) {
			return fmt.Errorf("sshvault config: written, but the agent did not reload it: %w", err)
		}
		fmt.Fprintf(os.Stderr, "Wrote %s\n", e.configFile())
		return nil
	}
	cfg, err := approve.LoadConfig(e.configFile())
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(cfg.JSON())
	}
	fmt.Printf("# %s\n%s", e.configFile(), cfg.Format())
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
