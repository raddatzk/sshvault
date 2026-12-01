// sshvault – SSH agent with an iCloud vault (DESIGN.md).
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

const usageText = `sshvault – SSH agent with an iCloud vault

  sshvault init [--policy biometry|presence|none] [--replace]
      create the device key in the Secure Enclave (if needed) and a new vault
  sshvault keygen NAME [--type ed25519|ecdsa] [--comment TEXT] [--pub FILE] [--hosts H,H] [--alias A]
      create a new key directly in the vault (never as a file); prints the public key
  sshvault import PATH [--name NAME] [--hosts H,H] [--alias A]
      move an existing private OpenSSH key (ed25519, ECDSA, RSA) into the vault
  sshvault pubkey NAME
      print the verified public key (authorized_keys line); unlocks the vault
  sshvault hosts NAME [--hosts H,H] [--add H,H] [--remove H,H] [--alias A] [--no-alias] [--clear]
      show or change the hosts a key is restricted to; --alias for a second account (github-work)
  sshvault ssh-config
      regenerate ~/.ssh/sshvault/config (also done automatically); Include it in ~/.ssh/config
  sshvault export NAME --out FILE [--no-passphrase]
      write the private key in OpenSSH format to a new file; passphrase optional (your choice)
  sshvault list
      show the keys in the vault (without unlocking)
  sshvault rm NAME|ID
      remove a key from the vault
  sshvault verify
      unlock the vault and check every entry
  sshvault agent [--socket PATH] [-v]
      start the agent
  sshvault status
      show vault, binding, devices, recovery (without unlocking)
  sshvault version
      print the version

Devices and recovery:
  sshvault pair [--policy P]            on the NEW Mac: request pairing, show the pairing code
  sshvault pair approve [ID]            on an already PAIRED Mac: check and approve the request
  sshvault device rm NAME|ID            remove another device
  sshvault recovery setup [--replace]   create and set up a recovery passphrase
  sshvault recover [--policy P]         on a new Mac: join using the recovery passphrase
  sshvault rotate                       create a new vault key (after losing a device)
  sshvault rebind                       after a rotation on another Mac: bind again

Environment:
  SSHVAULT_VAULT  vault folder (default: iCloud Drive/sshvault)
  SSHVAULT_HOME   local folder for the device key, state and socket
                  (default: ~/Library/Application Support/sshvault)
  SSHVAULT_SE     path to the helper sshvault-se (default: next to sshvault)
  SSHVAULT_DEVICE_NAME  name of this Mac when creating the device key (default: computer name)

Approvals: ~/Library/Application Support/sshvault/config (default: approve-for 1m)
  approve-for 1m
  notify yes
  host github.com
    approve-for 5m
  key prod
    approve-for 0
Signing log: ~/Library/Application Support/sshvault/sign.log

Install: scripts/install.sh (programs, LaunchAgent, symlink ~/.ssh/sshvault.sock)
Hook into ~/.ssh/config (SSH_AUTH_SOCK stays unchanged):
  Host *
    IdentityAgent ~/.ssh/sshvault.sock
`

// version is set at build time (-ldflags "-X main.version=…"); "dev" for local builds.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmds := map[string]func([]string) error{
		"init":       cmdInit,
		"import":     cmdImport,
		"keygen":     cmdKeygen,
		"hosts":      cmdHosts,
		"ssh-config": cmdSSHConfig,
		"export":     cmdExport,
		"pubkey":     cmdPubkey,
		"list":       cmdList,
		"rm":         cmdRemove,
		"verify":     cmdVerify,
		"agent":      cmdAgent,
		"version":    func([]string) error { fmt.Println("sshvault", version); return nil },
		"status":     cmdStatus,
		"pair":       cmdPair,
		"rebind":     cmdRebind,
		"recovery":   cmdRecovery,
		"recover":    cmdRecover,
		"device":     cmdDevice,
		"rotate":     cmdRotate,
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

// parse allows flags before and after the positional arguments (sshvault rm NAME -v).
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
	policy := fs.String("policy", "biometry", "access policy of the device key: biometry, presence, none")
	replace := fs.Bool("replace", false, "give up the binding to a previous vault (its keys are then no longer reachable on this Mac)")
	if len(parse(fs, args)) != 0 {
		usage()
	}
	if *policy == "none" {
		fmt.Fprintln(os.Stderr, "Warning: policy none – the vault key can be unwrapped without Touch ID. For tests only.")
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
		fmt.Printf("Device key created in the Secure Enclave (%s, policy %s)\n", dev.Name, *policy)
	}
	v := env.vault(dev) // dev.PublicKey has been checked against the Secure Enclave (env.device)
	if err := v.Init(*replace); err != nil {
		return err
	}
	fmt.Printf("Vault created: %s\n", v.Dir)
	fmt.Println("Note: until a recovery passphrase is set up (M4), the vault depends on this Mac alone.")
	return nil
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	name := fs.String("name", "", "name in the vault (default: the key's comment)")
	hosts, alias := metaFlags(fs)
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
	u, err := v.Unlock(fmt.Sprintf("import the key “%s” into the vault", *name))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.ImportWithMeta(key, *name, comment, vault.Meta{Hosts: parseHosts(*hosts), Alias: *alias})
	if err != nil {
		return err
	}
	refreshSSHConfig(env, u)
	fmt.Printf("imported: %s (%s %s)\n", info.Name, info.PublicKey.Type(), ssh.FingerprintSHA256(info.PublicKey))
	fmt.Printf("The original file %s is unchanged; delete it once everything runs through sshvault.\n", path)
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
	u, err := v.Unlock(fmt.Sprintf("remove the key “%s” from the vault", pos[0]))
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.Remove(pos[0])
	if err == nil {
		refreshSSHConfig(env, u)
	}
	if err != nil {
		return err
	}
	if info.Name == "" {
		info.Name = info.ID
	}
	fmt.Printf("removed: %s\n", info.Name)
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
	u, err := v.Unlock("verify the vault")
	if err != nil {
		return err
	}
	defer u.Close()
	infos, err := u.Verify()
	if err != nil {
		return err
	}
	printInfos(infos)
	fmt.Printf("ok: %d entries verified (HMAC, counter, hashes, decryption)\n", len(infos))
	return nil
}

func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	socket := fs.String("socket", "", "path of the agent socket (default: $SSHVAULT_HOME/agent.sock)")
	verbose := fs.Bool("v", false, "also log List and extensions")
	if len(parse(fs, args)) != 0 {
		usage()
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	// x/crypto/ssh/agent also writes rejected requests to the standard log;
	// the session already logs them itself.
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
	// In the agent: one dialog with our text for approval and Secure Enclave (M0), and no
	// dialog stays open forever.
	env.helper.Preauth = true
	env.helper.Timeout = 60 * time.Second

	keys := vault.NewKeys(v, "unlock the vault for SSH")
	keys.Warn = func(err error) { log.Warn("vault", "err", err) }
	keys.OnUnlock = func(u *vault.Unlocked) {
		if _, err := writeSSHConfig(env, u); err != nil {
			log.Warn("ssh config not updated", "err", err)
		}
	}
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
	ag.HostNames = func(k ssh.PublicKey) []string { return approve.HostNames(k, approver.KnownHosts...) }
	ag.Audit = func(ev agent.Event) {
		audit.Record(ev)
		if approver.Degraded() {
			keys.Lock() // without lock monitoring, do not keep the vault key in memory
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

	log.Info("ready", "socket", *socket, "vault", v.Dir, "keys", len(entries), "approve-for", cfg.ApproveFor, "notify", cfg.Notify)
	srv := &server.Server{Agent: ag, Log: log}
	err = srv.Serve(l)
	log.Info("stopped")
	return err
}

func printInfos(infos []vault.Info) {
	if len(infos) == 0 {
		fmt.Println("(no keys in the vault)")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tTYPE\tFINGERPRINT\tHOSTS\tCOMMENT")
	for _, i := range infos {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", i.Name, i.PublicKey.Type(), ssh.FingerprintSHA256(i.PublicKey), describeMeta(i), i.Comment)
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

// readPassphrase reads from the terminal without echo, not from stdin.
func readPassphrase(path string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("key is encrypted, but there is no terminal for the passphrase")
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Passphrase for %s: ", path)
	pass, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return pass, err
}
