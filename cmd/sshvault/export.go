package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/approve"
)

// sshvault export NAME --out FILE [--no-passphrase]
//
// Writes the private key in OpenSSH format to a new file (0600, never stdout). A passphrase is
// optional and the user's decision: asked interactively (empty = unencrypted) unless
// --no-passphrase is given. Every export is logged to sign.log and shown as a notification.
func cmdExport(args []string) error {
	fs := newFlags("export")
	out := fs.String("out", "", "file to write the private key to (must not exist)")
	noPass := fs.Bool("no-passphrase", false, "export unencrypted without asking")
	passStdin := fs.Bool("passphrase-stdin", false, "read the passphrase as one line from stdin, empty = unencrypted (for the app, which asks twice itself)")
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	if len(pos) != 1 {
		return wrongArgs(fs)
	}
	if *out == "" {
		return argsError(fs, "--out FILE is required")
	}
	name := pos[0]
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("sshvault: %s already exists", *out)
	}

	if *noPass && *passStdin {
		return argsError(fs, "--no-passphrase and --passphrase-stdin exclude each other")
	}
	var pass []byte
	if *passStdin {
		p, err := passphraseFrom(os.Stdin)
		if err != nil {
			return err
		}
		pass = p
		defer clear(pass)
	} else if !*noPass {
		p, err := readLine("Passphrase for the exported key (empty = unencrypted): ", true)
		if err != nil {
			return err
		}
		if len(p) > 0 {
			again, err := readLine("Repeat passphrase: ", true)
			if err != nil {
				clear(p)
				return err
			}
			same := string(again) == string(p)
			clear(again)
			if !same {
				clear(p)
				return errors.New("sshvault: passphrases do not match – nothing exported")
			}
		}
		pass = p
		defer clear(pass)
	}
	encrypted := len(pass) > 0

	e, v, err := boundVault()
	if err != nil {
		return err
	}
	reason := fmt.Sprintf("export the private key “%s” to a file", name)
	if !encrypted {
		reason = fmt.Sprintf("export the private key “%s” unencrypted to a file", name)
	}
	u, err := v.Unlock(reason)
	if err != nil {
		return err
	}
	defer u.Close()
	pem, info, err := u.Export(name, pass)
	if err != nil {
		return err
	}
	defer clear(pem)

	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(pem); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fp := ssh.FingerprintSHA256(info.PublicKey)
	if err := approve.RecordExport(filepath.Join(e.home, "sign.log"), info.Name, fp, encrypted); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not write sign.log:", err)
	}
	state := "encrypted with your passphrase"
	if !encrypted {
		state = "UNENCRYPTED"
	}
	if cfg, err := approve.LoadConfig(filepath.Join(e.home, "config")); err != nil || cfg.Notify {
		approve.NotifyMacOS("sshvault", fmt.Sprintf("private key %s exported (%s)", info.Name, strings.ToLower(state)))
	}
	fmt.Fprintf(os.Stderr, "Exported %s (%s %s) to %s, %s.\n", info.Name, info.PublicKey.Type(), fp, *out, state)
	if !encrypted {
		fmt.Fprintln(os.Stderr, "The file holds the plain private key. SSDs, snapshots and backups may keep copies even after deleting it.")
	}
	return nil
}

// sshvault pubkey NAME: prints the verified public key (authorized_keys line). Unlocks the
// vault: the list readable without unlocking is unauthenticated, and a swapped public key in
// authorized_keys would give an attacker access.
func cmdPubkey(args []string) error {
	fs := newFlags("pubkey")
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	if len(pos) != 1 {
		return wrongArgs(fs)
	}
	_, v, err := boundVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(fmt.Sprintf("show the verified public key “%s”", pos[0]))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.Find(pos[0])
	if err != nil {
		return err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(info.PublicKey)))
	if info.Comment != "" {
		line += " " + info.Comment
	}
	fmt.Println(line)
	return nil
}
