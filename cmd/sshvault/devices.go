package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"sshvault/internal/i18n"
	"sshvault/internal/vault"
)

// --- Input: from the terminal; without a terminal (scripts, tests) from stdin.

var stdinReader = bufio.NewReader(os.Stdin)

func readLine(prompt string, secret bool) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprint(os.Stderr, prompt)
		line, err := stdinReader.ReadString('\n')
		if err != nil && line == "" {
			return nil, errors.New("sshvault: no input")
		}
		return []byte(strings.TrimSpace(line)), nil
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	if secret {
		b, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		return b, err
	}
	line, err := bufio.NewReader(tty).ReadString('\n')
	return []byte(strings.TrimSpace(line)), err
}

func confirm(question string) bool {
	answer, err := readLine(question+" [y/N] ", false)
	if err != nil {
		return false
	}
	switch strings.ToLower(string(answer)) {
	case "y", "yes", "j", "ja": // "j"/"ja" still accepted for compatibility
		return true
	}
	return false
}

func boundVault() (*env, *vault.Vault, error) {
	e, err := loadEnv()
	if err != nil {
		return nil, nil, err
	}
	v, err := e.existingVault()
	return e, v, err
}

// --- status

func cmdStatus(args []string) error {
	fs := newFlags("status")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	_, statErr := os.Stat(filepath.Join(e.vaultDir, "manifest.json"))
	vaultExists := statErr == nil
	v, err := e.existingVault()
	fp := ""
	if err == nil {
		if fp, err = v.BoundFingerprint(); err != nil {
			return err
		}
	}
	if fp == "" {
		// Not set up yet (no device key or not bound): the app shows its setup assistant.
		if *asJSON {
			out := statusJSON{Vault: e.vaultDir, VaultExists: vaultExists, Devices: []deviceJSON{},
				PairingRequests: []pairingJSON{}, SSHConfig: sshConfigState(e)}
			if v != nil {
				out.Device = deviceJSON{ID: v.Device.ID, Name: v.Device.Name, This: true}
			}
			return printJSON(out)
		}
		if err != nil {
			return err
		}
		return errors.New("sshvault: this Mac is not bound to a vault (sshvault init, pair or recover)")
	}
	st, err := v.Status()
	if err != nil {
		return err
	}
	reqs, _ := v.PairingRequests()
	ag, agErr := agentState(e)
	if *asJSON {
		out := statusJSON{
			Vault: e.vaultDir, VaultExists: true, Bound: true, Device: deviceJSON{ID: v.Device.ID, Name: v.Device.Name, This: true},
			Binding: fp, Keys: st.Entries, Recovery: st.Recovery, Devices: []deviceJSON{},
			PairingRequests: []pairingJSON{}, SSHConfig: sshConfigState(e), Agent: ag,
		}
		for _, d := range st.Devices {
			out.Devices = append(out.Devices, deviceJSON{ID: d.ID, Name: d.Name, Added: d.Added, This: d.ID == v.Device.ID})
		}
		for _, r := range reqs {
			out.PairingRequests = append(out.PairingRequests, pairingJSON{ID: r.ID, Name: r.Name, Created: r.Created, Code: vault.PairingCode(r)})
		}
		return printJSON(out)
	}
	fmt.Printf("Vault:      %s\n", e.vaultDir)
	fmt.Printf("Device:     %s (%s)\n", v.Device.Name, v.Device.ID)
	if fp == "" {
		fmt.Println("Binding:    none (sshvault init, pair or recover)")
	} else {
		fmt.Printf("Binding:    vault fingerprint %s\n", fp)
	}
	fmt.Printf("Keys:       %d\n", st.Entries)
	recovery := "not set up (sshvault recovery setup)"
	if st.Recovery {
		recovery = "set up"
	}
	fmt.Printf("Recovery:   %s\n", recovery)
	if agErr != nil {
		fmt.Printf("Agent:      unknown (%v)\n", agErr)
	} else {
		fmt.Printf("Agent:      %s\n", describeAgent(ag))
	}
	fmt.Println("Devices:")
	for _, d := range st.Devices {
		mark := ""
		if d.ID == v.Device.ID {
			mark = "  ← this Mac"
		}
		fmt.Printf("  %-24s %s  since %s%s\n", d.Name, d.ID, d.Added, mark)
	}
	if len(reqs) > 0 {
		fmt.Printf("Open pairing requests: %d (sshvault pair approve)\n", len(reqs))
	}
	fmt.Println("(read without unlocking, not verified)")
	return nil
}

// --- pair

func cmdPair(args []string) error {
	if len(args) > 0 && args[0] == "approve" {
		return cmdPairApprove(args[1:])
	}
	fs := newFlags("pair")
	policy := fs.String("policy", "presence", "access policy of the device key: presence (Touch ID or the Mac password), none (tests only)")
	steps := stepsFlag(fs)
	if err := noArgs(fs, args); err != nil {
		return err
	}
	useSteps(*steps)
	e, err := loadEnv()
	if err != nil {
		return err
	}
	dev, _, err := e.ensureDevice(*policy)
	if err != nil {
		return err
	}
	v := e.vault(dev)
	req, err := v.WritePairingRequest()
	if err != nil {
		return err
	}
	approved := false
	defer func() {
		if !approved {
			v.RemovePairingRequest(req.ID)
		}
	}()
	code := vault.PairingCode(req)
	ui.show("device", dev.Name, "")
	ui.show("pairing-code", code, fmt.Sprintf(`Pairing request for “%s” is in the vault.

    Pairing code: %s

Run this on an already paired Mac and compare the code:
    sshvault pair approve
`, dev.Name, code))
	ui.waiting("\nWaiting for approval (iCloud may take a while, cancel with Ctrl-C) …")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	deadline := time.Now().Add(15 * time.Minute)
	for {
		ok, err := v.HasDevice()
		if err != nil {
			return err
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("sshvault: no approval within 15 minutes")
		}
		select {
		case <-ctx.Done():
			return errors.New("sshvault: cancelled")
		case <-time.After(2 * time.Second):
		}
	}
	approved = true

	u, err := v.Inspect(dialog(i18n.CheckPaired))
	if err != nil {
		return err
	}
	defer u.Close()
	fp := u.Fingerprint()
	ui.show("fingerprint", fp, fmt.Sprintf("\nApproved. Vault fingerprint: %s\n", fp))
	if !ui.confirm("fingerprint", fp, "Does the other Mac show the same vault fingerprint?") {
		return errors.New("sshvault: not confirmed – this Mac stays unbound. Fingerprint does not match: the vault may have been substituted")
	}
	if err := u.Bind(); err != nil {
		return err
	}
	fmt.Println("This Mac is paired.")
	ui.done("paired", fp)
	return nil
}

func cmdPairApprove(args []string) error {
	fs := newFlags("pair approve")
	steps := stepsFlag(fs)
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	if len(pos) > 1 {
		return wrongArgs(fs)
	}
	useSteps(*steps)
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	reqs, problems := v.PairingRequests()
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "Note: request skipped:", p)
	}
	var req *vault.PairingRequest
	for i := range reqs {
		if len(pos) == 1 && reqs[i].ID == pos[0] {
			req = &reqs[i]
		}
	}
	switch {
	case len(pos) == 1 && req == nil:
		return fmt.Errorf("sshvault: request %s not found", pos[0])
	case len(pos) == 0 && len(reqs) == 1:
		req = &reqs[0]
	case len(pos) == 0 && len(reqs) == 0:
		return errors.New("sshvault: no pairing request found (run sshvault pair on the new Mac; has iCloud synced yet?)")
	case len(pos) == 0:
		fmt.Println("Several requests – pick one with sshvault pair approve ID:")
		for _, r := range reqs {
			fmt.Printf("  %s  %s  (%s)\n", r.ID, r.Name, r.Created)
		}
		return errors.New("sshvault: several requests; do not approve unexpected ones")
	}

	code := vault.PairingCode(*req)
	ui.show("pairing-request", req.Name, fmt.Sprintf("Device:    %s\nRequested: %s\n\n    Pairing code: %s\n\n", req.Name, req.Created, code))
	if !ui.confirm("pairing-code", code, "Does the new Mac show exactly this pairing code?") {
		return errors.New("sshvault: not approved")
	}
	u, err := v.Unlock(dialog(i18n.PairDevice, req.Name))
	if err != nil {
		return err
	}
	defer u.Close()
	if err := u.ApprovePairing(*req); err != nil {
		return err
	}
	recordAction(e, "paired", req.Name, "", note(i18n.NotePaired, req.Name))
	fp := u.Fingerprint()
	ui.show("fingerprint", fp, fmt.Sprintf("\nApproved. Confirm this vault fingerprint on the new Mac:\n\n    %s\n\n", fp))
	ui.done("approved", fp)
	return nil
}

// --- rebind (after a rotation on another Mac)

func cmdRebind(args []string) error {
	fs := newFlags("rebind")
	steps := stepsFlag(fs)
	if err := noArgs(fs, args); err != nil {
		return err
	}
	useSteps(*steps)
	_, v, err := boundVault()
	if err != nil {
		return err
	}
	old, _ := v.BoundFingerprint()
	u, err := v.Inspect(dialog(i18n.CheckRotated))
	if err != nil {
		return err
	}
	defer u.Close()
	now := u.Fingerprint()
	if old == now {
		fmt.Println("Fingerprint unchanged, nothing to do.")
		ui.done("unchanged", now)
		return nil
	}
	ui.show("previous-fingerprint", old, fmt.Sprintf("Before:  %s\nNow:     %s\n", old, now))
	if !ui.confirm("fingerprint", now, "Does the Mac on which the key was rotated show the new fingerprint?") {
		return errors.New("sshvault: not confirmed – binding unchanged")
	}
	if err := u.Bind(); err != nil {
		return err
	}
	fmt.Println("Bound again.")
	ui.done("rebound", now)
	return nil
}

// --- recovery

func cmdRecovery(args []string) error {
	if len(args) == 0 || args[0] != "setup" {
		return usageError{cmd: "recovery setup", msg: "missing subcommand: sshvault recovery setup"}
	}
	fs := newFlags("recovery setup")
	replace := fs.Bool("replace", false, "replace the existing recovery passphrase")
	steps := stepsFlag(fs)
	if err := noArgs(fs, args[1:]); err != nil {
		return err
	}
	useSteps(*steps)
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	want, err := newRecoveryPassphrase(ui, "New")
	if err != nil {
		return err
	}
	defer clear(want)
	reason, result, text := dialog(i18n.SetupRecovery), "recovery-set-up", note(i18n.NoteRecovery)
	if *replace {
		reason, result, text = dialog(i18n.ReplaceRecov), "recovery-replaced", note(i18n.NoteRecovRepl)
	}
	u, err := v.Unlock(reason)
	if err != nil {
		return err
	}
	defer u.Close()
	if err := u.SetupRecovery(want, *replace); err != nil {
		return err
	}
	recordAction(e, result, "", "", text)
	fmt.Println("Recovery set up.")
	ui.done("recovery", "")
	return nil
}

func cmdRecover(args []string) error {
	fs := newFlags("recover")
	policy := fs.String("policy", "presence", "access policy of the device key: presence (Touch ID or the Mac password), none (tests only)")
	steps := stepsFlag(fs)
	if err := noArgs(fs, args); err != nil {
		return err
	}
	useSteps(*steps)
	e, err := loadEnv()
	if err != nil {
		return err
	}
	dev, _, err := e.ensureDevice(*policy)
	if err != nil {
		return err
	}
	v := e.vault(dev)
	if fp, err := v.BoundFingerprint(); err != nil {
		return err
	} else if fp != "" {
		return vault.ErrAlreadyBound
	}
	typed, err := ui.secret("recovery-passphrase", "Recovery passphrase: ")
	if err != nil {
		return err
	}
	pass, err := vault.NormalizePassphrase(string(typed))
	clear(typed)
	if err != nil {
		return err
	}
	defer clear(pass)
	ui.waiting("Checking (Argon2id, takes a moment) …")
	u, err := v.Recover(pass)
	if err != nil {
		return err
	}
	defer u.Close()
	fp := u.Fingerprint()
	fmt.Printf("“%s” is registered and bound. Vault fingerprint: %s\n", dev.Name, fp)
	ui.done("recovered", fp)
	return nil
}

// --- device

func cmdDevice(args []string) error {
	if len(args) == 0 {
		return usageError{cmd: "device rm", msg: "missing subcommand: sshvault device rm NAME|ID (or device list)"}
	}
	switch args[0] {
	case "list":
		return cmdStatus(args[1:])
	case "rm":
		fs := newFlags("device rm")
		pos, perr := parse(fs, args[1:])
		if perr != nil {
			return perr
		}
		if len(pos) != 1 {
			return wrongArgs(fs)
		}
		e, v, err := boundVault()
		if err != nil {
			return err
		}
		u, err := v.Unlock(dialog(i18n.RemoveDevice, pos[0]))
		if err != nil {
			return err
		}
		defer u.Close()
		d, err := u.RemoveDevice(pos[0])
		if err != nil {
			return err
		}
		recordAction(e, "device-removed", d.Name, "", note(i18n.NoteDeviceRm, d.Name))
		fmt.Printf("removed: %s\n", d.Name)
		fmt.Println("If the device already knew the vault key (e.g. stolen), this is not enough: sshvault rotate,")
		fmt.Println("and replace the affected SSH keys.")
		return nil
	default:
		return usageError{cmd: "device rm", msg: fmt.Sprintf("unknown subcommand %q: sshvault device rm NAME|ID (or device list)", args[0])}
	}
}

// --- rotate

func cmdRotate(args []string) error {
	fs := newFlags("rotate")
	steps := stepsFlag(fs)
	if err := noArgs(fs, args); err != nil {
		return err
	}
	useSteps(*steps)
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(dialog(i18n.RotateKey))
	if err != nil {
		return err
	}
	defer u.Close()

	// The old recovery passphrase would open old, replayed manifests with the
	// compromised key. That is why every rotation gets a new one.
	var newPass []byte
	if has, err := u.HasRecovery(); err != nil {
		return err
	} else if has {
		pass, err := newRecoveryPassphrase(ui, "The previous recovery passphrase is no longer valid after the rotation. New")
		if err != nil {
			return err
		}
		newPass = pass
		defer clear(newPass)
	}
	fp, err := u.Rotate(newPass)
	if err != nil {
		return err
	}
	recordAction(e, "rotated", "", "", note(i18n.NoteRotated))
	fmt.Printf("\nVault key rotated. New vault fingerprint: %s\n", fp)
	fmt.Println("sshvault has backed up the previous state locally (Application Support/sshvault/backups).")
	fmt.Println("On every other paired Mac: run sshvault rebind and compare this fingerprint.")
	if newPass != nil {
		fmt.Println("Destroy the old recovery passphrase; only the new one is valid now.")
	} else {
		fmt.Println("No recovery set up: sshvault recovery setup")
	}
	ui.done("rotated", fp)
	return nil
}

// --- reset: this Mac leaves sshvault

func cmdReset(args []string) error {
	fs := newFlags("reset")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	e, err := loadEnv()
	if err != nil {
		return err
	}
	name := "this Mac"
	if v, err := e.existingVault(); err == nil {
		name = v.Device.Name
	}
	fmt.Printf("This removes %s's device key (also from the keychain), its binding and local settings\n", name)
	fmt.Printf("from %s.\nThe vault in iCloud Drive stays; this Mac can only join it again by pairing or recovery.\n", e.home)
	fmt.Println("Remove this Mac from the vault on another Mac too: sshvault device rm.")
	if !confirm("Reset sshvault on this Mac?") {
		return errors.New("sshvault: not reset")
	}
	// Fail closed (review after M6): an agent that does not answer may still be running.
	if ag, err := agentState(e); err != nil || ag != nil {
		return errors.New("sshvault: the agent is running or not answering; turn it off first (app: Settings → Agent, or brew services stop sshvault)")
	}
	// Deleting the device key cuts this Mac off for good: Touch ID first, like every other
	// change, so that a process cannot do it silently.
	if err := e.helper.Prompt(dialog(i18n.ResetDevice)); err != nil {
		return err
	}
	if err := e.helper.DeleteKey(); err != nil {
		return err
	}
	recordAction(e, "reset", name, "", note(i18n.NoteReset))
	for _, f := range []string{"device.key", "device.key.pub", "device.json", "state.json", "config"} {
		if err := os.Remove(filepath.Join(e.home, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	fmt.Println("Reset. sign.log and backups/ are kept; delete them yourself if you want.")
	return nil
}
