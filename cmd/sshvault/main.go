// sshvault – SSH agent with an iCloud vault (DESIGN.md).
package main

import (
	"context"
	"errors"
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
	"sshvault/internal/control"
	"sshvault/internal/i18n"
	"sshvault/internal/server"
	"sshvault/internal/vault"
)

// version is set at build time (-ldflags "-X main.version=…"); "dev" for local builds.
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func commandFuncs() map[string]func([]string) error {
	return map[string]func([]string) error{
		"init":              cmdInit,
		"import":            cmdImport,
		"keygen":            cmdKeygen,
		"hosts":             cmdHosts,
		"ssh-config":        cmdSSHConfig,
		"export":            cmdExport,
		"pubkey":            cmdPubkey,
		"list":              cmdList,
		"rm":                cmdRemove,
		"rename":            cmdRename,
		"verify":            cmdVerify,
		"agent":             cmdAgent,
		"version":           cmdVersion,
		"log":               cmdLog,
		"lock":              cmdLock,
		"test-notification": cmdTestNotification,
		"config":            cmdConfig,
		"reset":             cmdReset,
		"status":            cmdStatus,
		"pair":              cmdPair,
		"rebind":            cmdRebind,
		"recovery":          cmdRecovery,
		"recover":           cmdRecover,
		"device":            cmdDevice,
		"rotate":            cmdRotate,
		"help":              cmdHelp,
	}
}

// run dispatches and maps the result to an exit code: 0 ok or help, 1 error, 2 usage error.
func run(args []string) int {
	if len(args) == 0 {
		printOverview(os.Stderr)
		return 2
	}
	switch args[0] {
	case "-h", "-help", "--help":
		args = []string{"help"}
	case "-version", "--version":
		args = []string{"version"}
	}
	cmd, ok := commandFuncs()[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "sshvault: unknown command %q\nRun 'sshvault help' for a list of commands.\n", args[0])
		return 2
	}
	err := cmd(args[1:])
	var ue usageError
	switch {
	case err == nil, errors.Is(err, errHelpShown):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(os.Stderr, "sshvault %s: %s\nRun 'sshvault help %s' for usage.\n", ue.cmd, ue.msg, ue.cmd)
		return 2
	default:
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
}

func cmdVersion(args []string) error {
	if err := noArgs(newFlags("version"), args); err != nil {
		return err
	}
	fmt.Println("sshvault", version)
	return nil
}

func cmdInit(args []string) error {
	fs := newFlags("init")
	policy := fs.String("policy", "presence", "access policy of the device key: presence (Touch ID or the Mac password), none (tests only)")
	replace := fs.Bool("replace", false, "give up the binding to a previous vault (its keys are then no longer reachable on this Mac)")
	if err := noArgs(fs, args); err != nil {
		return err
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
	fmt.Println("Note: until a recovery passphrase is set up (sshvault recovery setup), the vault depends on this Mac alone.")
	return nil
}

func cmdImport(args []string) error {
	fs := newFlags("import")
	name := fs.String("name", "", "name in the vault (default: the key's comment)")
	passStdin := fs.Bool("passphrase-stdin", false, "read the key's passphrase as one line from stdin (for the app)")
	hosts, alias := metaFlags(fs)
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	if len(pos) != 1 {
		return wrongArgs(fs)
	}
	path := pos[0]
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	defer clear(pemBytes)
	key, err := vault.ParseOpenSSH(pemBytes, func() ([]byte, error) {
		if *passStdin {
			return passphraseFrom(os.Stdin)
		}
		return readPassphrase(path)
	})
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
	u, err := v.Unlock(dialog(i18n.ImportKey, *name))
	if err != nil {
		return err
	}
	defer u.Close()
	m, err := meta(*hosts, *alias)
	if err != nil {
		return err
	}
	info, err := u.ImportWithMeta(key, *name, comment, m)
	if err != nil {
		return err
	}
	refreshSSHConfig(env, u)
	fmt.Printf("imported: %s (%s %s)\n", info.Name, info.PublicKey.Type(), ssh.FingerprintSHA256(info.PublicKey))
	fmt.Printf("The original file %s is unchanged; delete it once everything runs through sshvault.\n", path)
	return nil
}

func cmdList(args []string) error {
	fs := newFlags("list")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := noArgs(fs, args); err != nil {
		return err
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
	if *asJSON {
		if err != nil {
			return err
		}
		out := make([]keyJSON, 0, len(infos))
		for _, i := range infos {
			out = append(out, toKeyJSON(i))
		}
		return printJSON(out)
	}
	printInfos(infos)
	return err
}

func cmdRemove(args []string) error {
	fs := newFlags("rm")
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	if len(pos) != 1 {
		return wrongArgs(fs)
	}
	env, err := loadEnv()
	if err != nil {
		return err
	}
	v, err := env.existingVault()
	if err != nil {
		return err
	}
	// A broken config would stop the agent anyway; fix it before anything changes.
	cfg, err := approve.LoadConfig(env.configFile())
	if err != nil {
		return err
	}
	u, err := v.Unlock(dialog(i18n.RemoveKey, pos[0]))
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
	// info.Name is empty for a damaged entry: its rules are unknown and stay.
	rules, rulesErr := removeKeyRules(env.configFile(), cfg, info.Name)
	if info.Name == "" {
		info.Name = info.ID
	}
	fmt.Printf("removed: %s\n", info.Name)
	if rulesErr != nil {
		return fmt.Errorf("sshvault rm: the key is removed, but its rules in %s are not: %w", env.configFile(), rulesErr)
	}
	if len(rules) == 0 {
		return nil
	}
	for _, id := range rules {
		fmt.Printf("rule removed: %s\n", id)
	}
	if _, err := control.Reload(env.controlSocket()); err != nil && !errors.Is(err, control.ErrNotRunning) {
		fmt.Fprintln(os.Stderr, "warning: the agent did not reload the rules:", err)
	}
	return nil
}

func cmdVerify(args []string) error {
	fs := newFlags("verify")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	env, err := loadEnv()
	if err != nil {
		return err
	}
	v, err := env.existingVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(dialog(i18n.VerifyVault))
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
	fs := newFlags("agent")
	socket := fs.String("socket", "", "path of the agent socket (default: $SSHVAULT_HOME/agent.sock)")
	controlPath := fs.String("control", "", "path of the control socket for the app (default: $SSHVAULT_HOME/control.sock)")
	logPath := fs.String("log", "", "append the log to this file instead of stderr (~/ allowed; rotated at 10 MB)")
	verbose := fs.Bool("v", false, "also log List and extensions")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	var logOut io.Writer = os.Stderr
	if *logPath != "" {
		f, err := openLog(expandHome(*logPath), 10<<20)
		if err != nil {
			return err
		}
		defer f.Close()
		logOut = f
	}
	log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: level}))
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
	if *controlPath == "" {
		*controlPath = env.controlSocket()
	}
	configFile := filepath.Join(env.home, "config")
	cfg, err := approve.LoadConfig(configFile)
	if err != nil {
		return err
	}
	// In the agent: one dialog with our text for approval and Secure Enclave (M0), and no
	// dialog stays open forever.
	env.helper.Preauth = true
	env.helper.Timeout = 60 * time.Second

	lang := i18n.Detect()
	keys := vault.NewKeys(v, i18n.T(lang, i18n.UnlockForSSH))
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
		Lang:       lang,
		// until-lock rules count only with a confirmation the unlocked vault accepts, and key
		// rules only for the name in the verified manifest (DESIGN.md, "Approval rules").
		ConfigMAC: keys.ConfigMAC,
		VerifiedName: func(fp string) (string, bool) {
			if !keys.Unlocked() {
				return "", false // List would be the unauthenticated one
			}
			entries, err := keys.List()
			if err != nil {
				return "", false
			}
			for _, e := range entries {
				if ssh.FingerprintSHA256(e.PublicKey) == fp {
					return e.Comment, true
				}
			}
			return "", false
		},
	}
	hub := &control.Hub{}
	backend := &agentBackend{
		state: control.State{Version: version, PID: os.Getpid(), Since: time.Now().Format(time.RFC3339), Socket: *socket, Vault: v.Dir},
		keys:  keys, approver: approver, configFile: configFile,
	}
	publishState := func() {
		st := backend.State()
		hub.Publish(control.Event{Type: "state", State: &st})
	}
	approver.OnExpire = publishState
	audit := &approve.Audit{Approver: approver, File: filepath.Join(env.home, "sign.log"), Notify: func(title, text string) { go env.notify(title, text, true) }, Log: log,
		Offer: newOffers(env, hub, lang, log, func(cr approve.Criteria) {
			approver.Extend(cr)
			publishState()
		}).show,
		Publish: func(l approve.LogLine) { hub.Publish(control.Event{Type: "signature", Signature: &l}) }}
	ag := agent.New(keys, approver, log)
	ag.HostNames = func(k ssh.PublicKey) []string { return approve.HostNames(k, approver.KnownHosts...) }
	ag.Audit = func(ev agent.Event) {
		audit.Record(ev)
		if approver.Degraded() {
			keys.Lock() // without lock monitoring, do not keep the vault key in memory
		}
		publishState()
	}

	l, err := server.Listen(*socket)
	if err != nil {
		return err
	}
	cl, err := control.Listen(*controlPath)
	if err != nil {
		l.Close()
		return fmt.Errorf("control socket: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		l.Close()
		cl.Close()
	}()

	entries, err := keys.List()
	if err != nil {
		l.Close()
		cl.Close()
		return err
	}
	// Short notices when the agent unlocks the vault and when a lock closes it (notify-unlock).
	// Not in safe mode: there the vault is locked after every signature, so every login would
	// produce an "unlocked" notice.
	// notify-unlock is read at the time of the notice, so reload-config applies to it.
	notices := &approve.VaultNotices{Enabled: true, Lang: lang, Notify: func(title, text string) {
		if approver.CurrentConfig().NotifyUnlock {
			go env.notify(title, text, true)
		}
	}}
	writeConfig := keys.OnUnlock
	keys.OnUnlock = func(u *vault.Unlocked) {
		writeConfig(u)
		if !approver.Degraded() {
			notices.Unlocked()
		}
		publishState()
	}
	lockAll := func() {
		wasUnlocked := keys.Unlocked()
		keys.Lock()
		approver.Clear()
		notices.Locked(wasUnlocked)
	}
	backend.lock = lockAll
	watcher := &approve.LockWatcher{
		Start: env.helper.Watch,
		OnLock: func() {
			lockAll()
			publishState()
		},
		SetDegraded: func(on bool) {
			if approver.Degraded() != on {
				approver.SetDegraded(on)
				publishState()
			}
		},
		Log:     log,
		Backoff: 5 * time.Second,
	}
	go watcher.Run(ctx)

	ctl := &control.Server{Backend: backend, Hub: hub, Log: log, Verify: func(p agent.Peer) error {
		ok, err := env.helper.VerifyToken(p.Token)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("not the sshvault app or CLI")
		}
		return nil
	}}
	go ctl.Serve(cl)

	log.Info("ready", "socket", *socket, "control", *controlPath, "vault", v.Dir, "keys", len(entries), "approve-for", cfg.ApproveFor, "notify", cfg.Notify, "notify-unlock", cfg.NotifyUnlock)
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
