package main

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"os"
	"strings"

	"sshvault/internal/approve"
	"sshvault/internal/control"
	"sshvault/internal/i18n"
	"sshvault/internal/vault"
)

// sshvault rename NAME|ID NEW
//
// Renames a key in the vault (key, comment, hosts and aliases stay) and the approval rules on
// this Mac that name it, with their until-lock confirmations (DESIGN.md, "Renaming a key").
func cmdRename(args []string) error {
	fs := newFlags("rename")
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	if len(pos) != 2 {
		return wrongArgs(fs)
	}
	from, to := pos[0], strings.TrimSpace(pos[1])
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	// A broken config would stop the agent anyway; fix it before anything changes.
	cfg, err := approve.LoadConfig(e.configFile())
	if err != nil {
		return err
	}
	u, err := v.Unlock(dialog(i18n.RenameKey, from, to))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.Find(from)
	if err != nil {
		return err
	}
	// Rules first: if they cannot follow, the vault stays as it is.
	renamed, err := cfg.RenameKey(info.Name, to)
	if err != nil {
		return fmt.Errorf("sshvault rename: %w", err)
	}
	if info, err = u.Rename(info.ID, to); err != nil {
		return err
	}
	refreshSSHConfig(e, u)
	fmt.Printf("renamed: %s → %s\n", from, info.Name)
	if len(renamed) == 0 {
		return nil
	}
	if err := saveRenamedRules(e.configFile(), cfg, renamed, u.ConfigMAC); err != nil {
		return fmt.Errorf("sshvault rename: the key is renamed, but its rules in %s are not: %w", e.configFile(), err)
	}
	for before, after := range renamed {
		fmt.Printf("rule: %s → %s\n", before, after)
	}
	if _, err := control.Reload(e.controlSocket()); err != nil && !errors.Is(err, control.ErrNotRunning) {
		fmt.Fprintln(os.Stderr, "warning: the agent did not reload the rules:", err)
	}
	return nil
}

// saveRenamedRules writes the config (canonical form, comments are lost as with
// sshvault config --set-json) and config.mac after RenameKey or RemoveKey (renamed nil).
func saveRenamedRules(configFile string, cfg *approve.Config, renamed map[string]string, mac func([]byte) []byte) error {
	old, err := approve.LoadConfirmations(configFile)
	if err != nil {
		old = map[string][]byte{}
	}
	if err := vault.WriteFileAtomic(configFile, []byte(cfg.Format())); err != nil {
		return err
	}
	return approve.WriteConfirmations(configFile, carryConfirmations(cfg, old, renamed, mac))
}

// removeKeyRules drops the rules of a removed key from the config and their confirmations from
// config.mac; without such rules the file stays as it is.
func removeKeyRules(configFile string, cfg *approve.Config, name string) ([]string, error) {
	gone := cfg.RemoveKey(name)
	if len(gone) == 0 {
		return nil, nil
	}
	return gone, saveRenamedRules(configFile, cfg, nil, nil)
}

// carryConfirmations keeps the confirmations of cfg's until-lock rules (cfg already renamed).
// A renamed rule gets a new MAC only if its old one is valid, so renaming never confirms a
// rule that was not confirmed before. Entries of rules that are not in cfg are dropped: a stale
// one could otherwise confirm a renamed rule that happens to get its text.
func carryConfirmations(cfg *approve.Config, old map[string][]byte, renamed map[string]string, mac func([]byte) []byte) map[string][]byte {
	before := make(map[string]string, len(renamed))
	for o, n := range renamed {
		before[n] = o
	}
	out := map[string][]byte{}
	for _, id := range cfg.UntilLockRules() {
		oldID, wasRenamed := before[id]
		if !wasRenamed {
			if m, ok := old[id]; ok {
				out[id] = m
			}
			continue
		}
		if m, ok := old[oldID]; ok && hmac.Equal(m, mac(approve.ConfirmationData(oldID))) {
			out[id] = mac(approve.ConfirmationData(id))
		}
	}
	return out
}
