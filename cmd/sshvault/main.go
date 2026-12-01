// sshvault – SSH-Agent mit iCloud-Tresor (DESIGN.md).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"sshvault/internal/agent"
	"sshvault/internal/approve"
	"sshvault/internal/server"
	"sshvault/internal/vault"
)

const usageText = `sshvault – SSH-Agent mit iCloud-Tresor

  sshvault init [--policy biometry|presence|none] [--replace]
      Geräteschlüssel in der Secure Enclave erzeugen (falls nötig) und neuen Tresor anlegen
  sshvault keygen NAME [--type ed25519|ecdsa] [--comment TEXT] [--pub FILE]
      neuen Schlüssel direkt im Tresor erzeugen (nie als Datei); gibt den öffentlichen aus
  sshvault import PATH [--name NAME]
      bestehenden privaten OpenSSH-Schlüssel (ed25519, ECDSA, RSA) in den Tresor übernehmen
  sshvault list
      Schlüssel im Tresor anzeigen (ohne Entsperren)
  sshvault rm NAME|ID
      Schlüssel aus dem Tresor entfernen
  sshvault verify
      Tresor entsperren und jeden Eintrag prüfen
  sshvault agent [--socket PATH] [-v]
      Agent starten
  sshvault status
      Tresor, Bindung, Geräte, Recovery anzeigen (ohne Entsperren)

Geräte und Recovery:
  sshvault pair [--policy P]            auf dem NEUEN Mac: Kopplung anfragen, Prüfcode zeigen
  sshvault pair approve [ID]            auf einem GEKOPPELTEN Mac: Anfrage prüfen und freigeben
  sshvault device rm NAME|ID            anderes Gerät austragen
  sshvault recovery setup [--replace]   Recovery-Passphrase erzeugen und einrichten
  sshvault recover [--policy P]         auf einem neuen Mac: mit Recovery-Passphrase einbinden
  sshvault rotate                       neuen Vault Key erzeugen (nach Geräteverlust)
  sshvault rebind                       nach einer Rotation auf einem anderen Mac: neu binden

Umgebung:
  SSHVAULT_VAULT  Tresor-Ordner (Standard: iCloud Drive/sshvault)
  SSHVAULT_HOME   lokaler Ordner für Geräteschlüssel, Zustand und Socket
                  (Standard: ~/Library/Application Support/sshvault)
  SSHVAULT_SE     Pfad zum Helfer sshvault-se (Standard: neben sshvault)
  SSHVAULT_DEVICE_NAME  Name dieses Macs beim Anlegen des Geräteschlüssels (Standard: Computername)

Freigaben: ~/Library/Application Support/sshvault/config (Standard: approve-for 1m)
  approve-for 1m
  notify yes
  host github.com
    approve-for 5m
  key prod
    approve-for 0
Signatur-Log: ~/Library/Application Support/sshvault/sign.log

Installieren: scripts/install.sh (Programme, LaunchAgent, Symlink ~/.ssh/sshvault.sock)
Einbinden in ~/.ssh/config (SSH_AUTH_SOCK bleibt unverändert):
  Host *
    IdentityAgent ~/.ssh/sshvault.sock
`

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmds := map[string]func([]string) error{
		"init":     cmdInit,
		"import":   cmdImport,
		"keygen":   cmdKeygen,
		"list":     cmdList,
		"rm":       cmdRemove,
		"verify":   cmdVerify,
		"agent":    cmdAgent,
		"status":   cmdStatus,
		"pair":     cmdPair,
		"rebind":   cmdRebind,
		"recovery": cmdRecovery,
		"recover":  cmdRecover,
		"device":   cmdDevice,
		"rotate":   cmdRotate,
	}
	run, ok := cmds[os.Args[1]]
	if !ok {
		usage()
	}
	if err := run(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, usageText)
	os.Exit(2)
}

// parse erlaubt Flags vor und nach den Positionsargumenten (sshvault rm NAME -v).
func parse(fs *flag.FlagSet, args []string) []string {
	fs.Usage = usage
	var positional []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return positional
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	policy := fs.String("policy", "biometry", "Zugriffsregel des Geräteschlüssels: biometry, presence, none")
	replace := fs.Bool("replace", false, "Bindung an einen bisherigen Tresor aufgeben (dessen Schlüssel sind dann auf diesem Mac nicht mehr erreichbar)")
	if len(parse(fs, args)) != 0 {
		usage()
	}
	if *policy == "none" {
		fmt.Fprintln(os.Stderr, "Warnung: Policy none – der Vault Key lässt sich ohne Touch ID entpacken. Nur für Tests.")
	}
	env, err := loadEnv()
	if err != nil {
		return err
	}
	dev, created, err := env.ensureDevice(*policy)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("Geräteschlüssel in der Secure Enclave erzeugt (%s, Policy %s)\n", dev.Name, *policy)
	}
	v := env.vault(dev) // dev.PublicKey ist gegen die Secure Enclave geprüft (env.device)
	if err := v.Init(*replace); err != nil {
		return err
	}
	fmt.Printf("Tresor angelegt: %s\n", v.Dir)
	fmt.Println("Hinweis: Bis zur Recovery-Passphrase (M4) hängt der Tresor allein an diesem Mac.")
	return nil
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	name := fs.String("name", "", "Name im Tresor (Standard: Kommentar des Schlüssels)")
	pos := parse(fs, args)
	if len(pos) != 1 {
		usage()
	}
	path := pos[0]
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	defer clear(pemBytes)
	key, err := vault.ParseOpenSSH(pemBytes, func() ([]byte, error) { return readPassphrase(path) })
	if err != nil {
		return fmt.Errorf("sshvault: %s: %w", path, err)
	}
	comment := commentFromPub(path)
	if *name == "" {
		*name = comment
		if *name == "" {
			*name = filepath.Base(path)
		}
	}

	env, err := loadEnv()
	if err != nil {
		return err
	}
	v, err := env.existingVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(fmt.Sprintf("den Schlüssel „%s“ in den Tresor importieren", *name))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.Import(key, *name, comment)
	if err != nil {
		return err
	}
	fmt.Printf("importiert: %s (%s %s)\n", info.Name, info.PublicKey.Type(), ssh.FingerprintSHA256(info.PublicKey))
	fmt.Printf("Die Originaldatei %s ist unverändert; löschen, sobald alles über sshvault läuft.\n", path)
	return nil
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	if len(parse(fs, args)) != 0 {
		usage()
	}
	env, err := loadEnv()
	if err != nil {
		return err
	}
	v, err := env.existingVault()
	if err != nil {
		return err
	}
	infos, err := v.List()
	printInfos(infos)
	return err
}

func cmdRemove(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ExitOnError)
	pos := parse(fs, args)
	if len(pos) != 1 {
		usage()
	}
	env, err := loadEnv()
	if err != nil {
		return err
	}
	v, err := env.existingVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(fmt.Sprintf("den Schlüssel „%s“ aus dem Tresor entfernen", pos[0]))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.Remove(pos[0])
	if err != nil {
		return err
	}
	if info.Name == "" {
		info.Name = info.ID
	}
	fmt.Printf("entfernt: %s\n", info.Name)
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	if len(parse(fs, args)) != 0 {
		usage()
	}
	env, err := loadEnv()
	if err != nil {
		return err
	}
	v, err := env.existingVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock("den Tresor prüfen")
	if err != nil {
		return err
	}
	defer u.Close()
	infos, err := u.Verify()
	if err != nil {
		return err
	}
	printInfos(infos)
	fmt.Printf("ok: %d Einträge geprüft (HMAC, Zähler, Hashes, Entschlüsselung)\n", len(infos))
	return nil
}

func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	socket := fs.String("socket", "", "Pfad des Agent-Sockets (Standard: $SSHVAULT_HOME/agent.sock)")
	verbose := fs.Bool("v", false, "auch List und Erweiterungen protokollieren")
	if len(parse(fs, args)) != 0 {
		usage()
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	// x/crypto/ssh/agent schreibt abgelehnte Anfragen zusätzlich ins Standard-Log;
	// das protokolliert die Session schon selbst.
	stdlog.SetOutput(io.Discard)

	env, err := loadEnv()
	if err != nil {
		return err
	}
	v, err := env.existingVault()
	if err != nil {
		return err
	}
	if *socket == "" {
		*socket = filepath.Join(env.home, "agent.sock")
	}
	cfg, err := approve.LoadConfig(filepath.Join(env.home, "config"))
	if err != nil {
		return err
	}
	// Im Agent: ein Dialog mit unserem Text für Freigabe und Secure Enclave (M0), und kein
	// Dialog bleibt ewig stehen.
	env.helper.Preauth = true
	env.helper.Timeout = 60 * time.Second

	keys := vault.NewKeys(v, "den Tresor für SSH entsperren")
	keys.Warn = func(err error) { log.Warn("Tresor", "err", err) }
	defer keys.Lock()

	userHome, _ := os.UserHomeDir()
	approver := &approve.Approver{
		Prompter:   env.helper,
		Vault:      keys,
		Config:     cfg,
		KnownHosts: []string{filepath.Join(userHome, ".ssh", "known_hosts"), "/etc/ssh/ssh_known_hosts"},
		Log:        log,
	}
	audit := &approve.Audit{Approver: approver, File: filepath.Join(env.home, "sign.log"), Notify: approve.NotifyMacOS, Log: log}
	ag := agent.New(keys, approver, log)
	ag.Audit = func(ev agent.Event) {
		audit.Record(ev)
		if approver.Degraded() {
			keys.Lock() // ohne Sperr-Überwachung den Vault Key nicht im Speicher lassen
		}
	}

	l, err := server.Listen(*socket)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		l.Close()
	}()

	entries, err := keys.List()
	if err != nil {
		l.Close()
		return err
	}
	watcher := &approve.LockWatcher{
		Start:       env.helper.Watch,
		OnLock:      func() { keys.Lock(); approver.Clear() },
		SetDegraded: approver.SetDegraded,
		Log:         log,
		Backoff:     5 * time.Second,
	}
	go watcher.Run(ctx)

	log.Info("bereit", "socket", *socket, "vault", v.Dir, "keys", len(entries), "approve-for", cfg.ApproveFor, "notify", cfg.Notify)
	srv := &server.Server{Agent: ag, Log: log}
	err = srv.Serve(l)
	log.Info("beendet")
	return err
}

func printInfos(infos []vault.Info) {
	if len(infos) == 0 {
		fmt.Println("(keine Schlüssel im Tresor)")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tTYP\tFINGERPRINT\tKOMMENTAR")
	for _, i := range infos {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", i.Name, i.PublicKey.Type(), ssh.FingerprintSHA256(i.PublicKey), i.Comment)
	}
	w.Flush()
}

func commentFromPub(path string) string {
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		return ""
	}
	if f := strings.Fields(string(pub)); len(f) >= 3 {
		return strings.Join(f[2:], " ")
	}
	return ""
}

// readPassphrase liest ohne Echo vom Terminal, nicht von stdin.
func readPassphrase(path string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("Schlüssel ist verschlüsselt, aber kein Terminal für die Passphrase")
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Passphrase für %s: ", path)
	pass, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return pass, err
}
