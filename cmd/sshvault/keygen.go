package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// sshvault keygen NAME: neuen Schlüssel im Tresor erzeugen. Auf stdout nur der öffentliche
// Schlüssel (für pbcopy oder authorized_keys), Hinweise auf stderr.
func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	typ := fs.String("type", "ed25519", "Schlüsseltyp: ed25519 oder ecdsa (P-256)")
	comment := fs.String("comment", "", "Kommentar im öffentlichen Schlüssel (Standard: NAME)")
	pubFile := fs.String("pub", "", "öffentlichen Schlüssel zusätzlich in diese Datei schreiben")
	pos := parse(fs, args)
	if len(pos) != 1 {
		usage()
	}
	name := pos[0]
	if *comment == "" {
		*comment = name
	}
	if *pubFile != "" {
		if _, err := os.Stat(*pubFile); err == nil {
			return fmt.Errorf("sshvault: %s existiert schon", *pubFile)
		}
	}
	_, v, err := boundVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(fmt.Sprintf("einen neuen Schlüssel „%s“ im Tresor erzeugen", name))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.Generate(*typ, name, *comment)
	if err != nil {
		return err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(info.PublicKey))) + " " + info.Comment
	fmt.Println(line)
	if *pubFile != "" {
		if err := os.WriteFile(*pubFile, []byte(line+"\n"), 0o644); err != nil {
			return errors.Join(fmt.Errorf("sshvault: Schlüssel ist im Tresor, aber %s ließ sich nicht schreiben", *pubFile), err)
		}
	}
	fmt.Fprintf(os.Stderr, "Erzeugt: %s (%s %s). Den öffentlichen Schlüssel oben beim Dienst oder in authorized_keys eintragen.\n",
		info.Name, info.PublicKey.Type(), ssh.FingerprintSHA256(info.PublicKey))
	return nil
}
