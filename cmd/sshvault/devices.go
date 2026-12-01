package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"sshvault/internal/vault"
)

// --- Eingaben: vom Terminal, ohne Terminal (Skripte, Tests) von stdin.

var stdinReader = bufio.NewReader(os.Stdin)

func readLine(prompt string, secret bool) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprint(os.Stderr, prompt)
		line, err := stdinReader.ReadString('\n')
		if err != nil && line == "" {
			return nil, errors.New("sshvault: keine Eingabe")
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
	answer, err := readLine(question+" [j/N] ", false)
	if err != nil {
		return false
	}
	switch strings.ToLower(string(answer)) {
	case "j", "ja", "y", "yes":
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
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	if len(parse(fs, args)) != 0 {
		usage()
	}
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	fmt.Printf("Tresor:     %s\n", e.vaultDir)
	fmt.Printf("Gerät:      %s (%s)\n", v.Device.Name, v.Device.ID)
	if fp, err := v.BoundFingerprint(); err != nil {
		return err
	} else if fp == "" {
		fmt.Println("Bindung:    keine (sshvault init, pair oder recover)")
	} else {
		fmt.Printf("Bindung:    Tresor-Fingerprint %s\n", fp)
	}
	st, err := v.Status()
	if err != nil {
		return err
	}
	fmt.Printf("Schlüssel:  %d\n", st.Entries)
	recovery := "nicht eingerichtet (sshvault recovery setup)"
	if st.Recovery {
		recovery = "eingerichtet"
	}
	fmt.Printf("Recovery:   %s\n", recovery)
	fmt.Println("Geräte:")
	for _, d := range st.Devices {
		mark := ""
		if d.ID == v.Device.ID {
			mark = "  ← dieser Mac"
		}
		fmt.Printf("  %-24s %s  seit %s%s\n", d.Name, d.ID, d.Added, mark)
	}
	if reqs, _ := v.PairingRequests(); len(reqs) > 0 {
		fmt.Printf("Offene Kopplungsanfragen: %d (sshvault pair approve)\n", len(reqs))
	}
	fmt.Println("(ohne Entsperren gelesen, nicht geprüft)")
	return nil
}

// --- pair

func cmdPair(args []string) error {
	if len(args) > 0 && args[0] == "approve" {
		return cmdPairApprove(args[1:])
	}
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	policy := fs.String("policy", "biometry", "Zugriffsregel des Geräteschlüssels: biometry, presence, none")
	if len(parse(fs, args)) != 0 {
		usage()
	}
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
	fmt.Printf("Kopplungsanfrage für „%s“ liegt im Tresor.\n\n", dev.Name)
	fmt.Printf("    Prüfcode: %s\n\n", vault.PairingCode(req))
	fmt.Println("Auf einem bereits gekoppelten Mac ausführen und den Code vergleichen:")
	fmt.Println("    sshvault pair approve")
	fmt.Println("\nWarte auf die Freigabe (iCloud kann etwas brauchen, Abbruch mit Ctrl-C) …")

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
			return errors.New("sshvault: keine Freigabe innerhalb von 15 Minuten")
		}
		select {
		case <-ctx.Done():
			return errors.New("sshvault: abgebrochen")
		case <-time.After(2 * time.Second):
		}
	}
	approved = true

	u, err := v.Inspect("den neu gekoppelten Tresor prüfen")
	if err != nil {
		return err
	}
	defer u.Close()
	fmt.Printf("\nFreigegeben. Tresor-Fingerprint: %s\n", u.Fingerprint())
	if !confirm("Zeigt der andere Mac denselben Tresor-Fingerprint?") {
		return errors.New("sshvault: nicht bestätigt – dieser Mac bleibt ungebunden. Fingerprint passt nicht: Tresor möglicherweise untergeschoben")
	}
	if err := u.Bind(); err != nil {
		return err
	}
	fmt.Println("Dieser Mac ist gekoppelt.")
	return nil
}

func cmdPairApprove(args []string) error {
	fs := flag.NewFlagSet("pair approve", flag.ExitOnError)
	pos := parse(fs, args)
	if len(pos) > 1 {
		usage()
	}
	_, v, err := boundVault()
	if err != nil {
		return err
	}
	reqs, problems := v.PairingRequests()
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "Hinweis: Anfrage übersprungen:", p)
	}
	var req *vault.PairingRequest
	for i := range reqs {
		if len(pos) == 1 && reqs[i].ID == pos[0] {
			req = &reqs[i]
		}
	}
	switch {
	case len(pos) == 1 && req == nil:
		return fmt.Errorf("sshvault: Anfrage %s nicht gefunden", pos[0])
	case len(pos) == 0 && len(reqs) == 1:
		req = &reqs[0]
	case len(pos) == 0 && len(reqs) == 0:
		return errors.New("sshvault: keine Kopplungsanfrage gefunden (auf dem neuen Mac sshvault pair; iCloud schon synchronisiert?)")
	case len(pos) == 0:
		fmt.Println("Mehrere Anfragen – eine auswählen mit sshvault pair approve ID:")
		for _, r := range reqs {
			fmt.Printf("  %s  %s  (%s)\n", r.ID, r.Name, r.Created)
		}
		return errors.New("sshvault: mehrere Anfragen; unerwartete nicht freigeben")
	}

	fmt.Printf("Gerät:    %s\nAngefragt: %s\n\n    Prüfcode: %s\n\n", req.Name, req.Created, vault.PairingCode(*req))
	if !confirm("Zeigt der neue Mac genau diesen Prüfcode?") {
		return errors.New("sshvault: nicht freigegeben")
	}
	u, err := v.Unlock(fmt.Sprintf("das Gerät „%s“ mit dem Tresor koppeln", req.Name))
	if err != nil {
		return err
	}
	defer u.Close()
	if err := u.ApprovePairing(*req); err != nil {
		return err
	}
	fmt.Printf("\nFreigegeben. Auf dem neuen Mac diesen Tresor-Fingerprint bestätigen:\n\n    %s\n\n", u.Fingerprint())
	return nil
}

// --- rebind (nach einer Rotation auf einem anderen Mac)

func cmdRebind(args []string) error {
	fs := flag.NewFlagSet("rebind", flag.ExitOnError)
	if len(parse(fs, args)) != 0 {
		usage()
	}
	_, v, err := boundVault()
	if err != nil {
		return err
	}
	old, _ := v.BoundFingerprint()
	u, err := v.Inspect("den rotierten Tresor prüfen")
	if err != nil {
		return err
	}
	defer u.Close()
	if old == u.Fingerprint() {
		fmt.Println("Fingerprint unverändert, nichts zu tun.")
		return nil
	}
	fmt.Printf("Bisher:  %s\nJetzt:   %s\n", old, u.Fingerprint())
	if !confirm("Zeigt der Mac, auf dem rotiert wurde, den neuen Fingerprint?") {
		return errors.New("sshvault: nicht bestätigt – Bindung unverändert")
	}
	if err := u.Bind(); err != nil {
		return err
	}
	fmt.Println("Neu gebunden.")
	return nil
}

// --- recovery

func cmdRecovery(args []string) error {
	if len(args) == 0 || args[0] != "setup" {
		usage()
	}
	fs := flag.NewFlagSet("recovery setup", flag.ExitOnError)
	replace := fs.Bool("replace", false, "bestehende Recovery-Passphrase ersetzen")
	if len(parse(fs, args[1:])) != 0 {
		usage()
	}
	_, v, err := boundVault()
	if err != nil {
		return err
	}
	want, err := askNewRecoveryPassphrase("Neue")
	if err != nil {
		return err
	}
	defer clear(want)
	u, err := v.Unlock("eine Recovery-Passphrase einrichten")
	if err != nil {
		return err
	}
	defer u.Close()
	if err := u.SetupRecovery(want, *replace); err != nil {
		return err
	}
	fmt.Println("Recovery eingerichtet.")
	return nil
}

func cmdRecover(args []string) error {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	policy := fs.String("policy", "biometry", "Zugriffsregel des Geräteschlüssels: biometry, presence, none")
	if len(parse(fs, args)) != 0 {
		usage()
	}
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
	typed, err := readLine("Recovery-Passphrase: ", true)
	if err != nil {
		return err
	}
	pass, err := vault.NormalizePassphrase(string(typed))
	clear(typed)
	if err != nil {
		return err
	}
	defer clear(pass)
	fmt.Fprintln(os.Stderr, "Prüfe (Argon2id, dauert einen Moment) …")
	u, err := v.Recover(pass)
	if err != nil {
		return err
	}
	defer u.Close()
	fmt.Printf("„%s“ ist eingetragen und gebunden. Tresor-Fingerprint: %s\n", dev.Name, u.Fingerprint())
	return nil
}

// --- device

func cmdDevice(args []string) error {
	if len(args) == 0 {
		usage()
	}
	switch args[0] {
	case "list":
		return cmdStatus(args[1:])
	case "rm":
		fs := flag.NewFlagSet("device rm", flag.ExitOnError)
		pos := parse(fs, args[1:])
		if len(pos) != 1 {
			usage()
		}
		_, v, err := boundVault()
		if err != nil {
			return err
		}
		u, err := v.Unlock(fmt.Sprintf("das Gerät „%s“ aus dem Tresor entfernen", pos[0]))
		if err != nil {
			return err
		}
		defer u.Close()
		d, err := u.RemoveDevice(pos[0])
		if err != nil {
			return err
		}
		fmt.Printf("entfernt: %s\n", d.Name)
		fmt.Println("Kannte das Gerät den Vault Key schon (z. B. gestohlen), reicht das nicht: sshvault rotate,")
		fmt.Println("und die betroffenen SSH-Schlüssel tauschen.")
		return nil
	default:
		usage()
		return nil
	}
}

// --- rotate

func cmdRotate(args []string) error {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	if len(parse(fs, args)) != 0 {
		usage()
	}
	_, v, err := boundVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock("den Vault Key rotieren")
	if err != nil {
		return err
	}
	defer u.Close()

	// Die alte Recovery-Passphrase würde alte, zurückgespielte Manifeste mit dem
	// kompromittierten Key öffnen. Deshalb gibt es bei jeder Rotation eine neue.
	var newPass []byte
	if has, err := u.HasRecovery(); err != nil {
		return err
	} else if has {
		pass, err := askNewRecoveryPassphrase("Die bisherige Recovery-Passphrase gilt nach der Rotation nicht mehr. Neue")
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
	fmt.Printf("\nVault Key rotiert. Neuer Tresor-Fingerprint: %s\n", fp)
	fmt.Println("Den alten Stand hat sshvault lokal gesichert (Application Support/sshvault/backups).")
	fmt.Println("Auf jedem anderen gekoppelten Mac: sshvault rebind und diesen Fingerprint vergleichen.")
	if newPass != nil {
		fmt.Println("Alte Recovery-Passphrase vernichten; nur noch die neue gilt.")
	} else {
		fmt.Println("Keine Recovery eingerichtet: sshvault recovery setup")
	}
	return nil
}

// askNewRecoveryPassphrase erzeugt eine Passphrase, zeigt sie einmal und lässt sie abtippen.
func askNewRecoveryPassphrase(intro string) ([]byte, error) {
	pass := vault.NewRecoveryPassphrase()
	fmt.Printf(`%s Recovery-Passphrase (wird nur jetzt angezeigt):

    %s

Damit kommt ein neuer Mac ohne gekoppeltes Gerät an alle Schlüssel. Ablegen, wo du
sie im Notfall findest und kein anderer: Papier im Tresor, Apple Passwörter oder beides.
Nicht im selben iCloud-Konto wie der Tresor, wenn du dich gegen einen kompromittierten
Apple-Account absichern willst.

`, intro, pass)
	typed, err := readLine("Zur Bestätigung abtippen: ", true)
	if err != nil {
		return nil, err
	}
	got, err := vault.NormalizePassphrase(string(typed))
	clear(typed)
	want, _ := vault.NormalizePassphrase(pass)
	if err != nil || string(got) != string(want) {
		clear(got)
		clear(want)
		return nil, errors.New("sshvault: stimmt nicht überein – nichts geändert")
	}
	clear(got)
	return want, nil
}
