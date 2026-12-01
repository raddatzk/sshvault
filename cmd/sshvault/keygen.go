package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"sshvault/internal/vault"
)

// sshvault keygen NAME: create a new key in the vault. Only the public key goes to stdout
// (for pbcopy or authorized_keys), notes go to stderr.
func cmdKeygen(args []string) error {
	fs := newFlags("keygen")
	typ := fs.String("type", "ed25519", "key type: ed25519 or ecdsa (P-256)")
	comment := fs.String("comment", "", "comment in the public key (default: NAME)")
	pubFile := fs.String("pub", "", "also write the public key to this file")
	hosts, alias := metaFlags(fs)
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	if len(pos) != 1 {
		return wrongArgs(fs)
	}
	name := pos[0]
	if *comment == "" {
		*comment = name
	}
	if *pubFile != "" {
		if _, err := os.Stat(*pubFile); err == nil {
			return fmt.Errorf("sshvault: %s already exists", *pubFile)
		}
	}
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(fmt.Sprintf("create a new key “%s” in the vault", name))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.GenerateWithMeta(*typ, name, *comment, vault.Meta{Hosts: parseHosts(*hosts), Alias: *alias})
	if err != nil {
		return err
	}
	refreshSSHConfig(e, u)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(info.PublicKey))) + " " + info.Comment
	fmt.Println(line)
	if *pubFile != "" {
		if err := os.WriteFile(*pubFile, []byte(line+"\n"), 0o644); err != nil {
			return errors.Join(fmt.Errorf("sshvault: the key is in the vault, but %s could not be written", *pubFile), err)
		}
	}
	fmt.Fprintf(os.Stderr, "Created: %s (%s %s). Add the public key above to the service or to authorized_keys.\n",
		info.Name, info.PublicKey.Type(), ssh.FingerprintSHA256(info.PublicKey))
	return nil
}
