package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// command describes a CLI command for the help. The options listed in the help come from the
// command's own FlagSet, so they cannot drift from the code.
type command struct {
	Name     string // as typed: "keygen", "pair approve"
	Args     string // positional arguments, e.g. "NAME"
	Group    string
	Summary  string // one line, lower case, no full stop
	Details  string // a short paragraph
	Examples []string
}

const (
	groupStart   = "Getting started"
	groupKeys    = "Keys"
	groupHosts   = "Hosts"
	groupDevices = "Devices and recovery"
	groupAgent   = "Agent and info"
)

var groups = []string{groupStart, groupKeys, groupHosts, groupDevices, groupAgent}

var commands = []command{
	{Name: "init", Group: groupStart,
		Summary:  "create the device key and a new vault (first Mac)",
		Details:  "Creates this Mac's device key in the Secure Enclave (if needed) and a new vault in iCloud Drive, and binds this Mac to it. On further Macs use 'sshvault pair' instead.",
		Examples: []string{"sshvault init"}},
	{Name: "pair", Group: groupStart,
		Summary:  "join an existing vault from a new Mac",
		Details:  "Run on the NEW Mac. Writes a pairing request, shows a pairing code and waits up to 15 minutes until a paired Mac approves it ('sshvault pair approve'). Then shows the vault fingerprint; confirm that the other Mac shows the same one.",
		Examples: []string{"sshvault pair"}},
	{Name: "pair approve", Args: "[ID]", Group: groupStart,
		Summary:  "approve a new Mac's pairing request",
		Details:  "Run on a Mac that is already paired. Shows the request's device name and pairing code; confirm only if the new Mac shows exactly the same code. Afterwards it shows the vault fingerprint for the new Mac. With several open requests, pass the ID.",
		Examples: []string{"sshvault pair approve"}},
	{Name: "recovery setup", Group: groupStart,
		Summary:  "create the recovery passphrase",
		Details:  "Generates a recovery passphrase (150 bits), shows it once and asks you to type it back. With it, a new Mac can join the vault without a paired Mac ('sshvault recover'). --replace replaces an existing one.",
		Examples: []string{"sshvault recovery setup"}},
	{Name: "recover", Group: groupStart,
		Summary:  "join the vault with the recovery passphrase",
		Details:  "For a new Mac when no paired Mac is available: creates the device key, asks for the recovery passphrase, adds this Mac to the vault and binds it.",
		Examples: []string{"sshvault recover"}},
	{Name: "status", Group: groupStart,
		Summary:  "show vault, binding, devices and recovery",
		Details:  "Reads the vault without unlocking (no Touch ID), so the shown data is not verified. Also shows whether the agent is running, locked or unlocked. Also available as 'sshvault device list'.",
		Examples: []string{"sshvault status", "sshvault status --json"}},

	{Name: "keygen", Args: "NAME", Group: groupKeys,
		Summary: "generate a new key directly in the vault",
		Details: "Creates an ed25519 (default) or ECDSA P-256 key in memory and stores it encrypted in the vault; the private key never exists as a file. Prints the public key on stdout.",
		Examples: []string{
			"sshvault keygen github --hosts github.com | pbcopy",
			"sshvault keygen github-work --hosts github.com --alias github.com=github-work",
			"sshvault keygen legacy --type ecdsa --pub ~/legacy.pub",
		}},
	{Name: "import", Args: "PATH", Group: groupKeys,
		Summary: "move an existing OpenSSH private key into the vault",
		Details: "Reads an OpenSSH private key (ed25519, ECDSA, RSA) and stores it encrypted in the vault. Asks for the key's passphrase if it is encrypted. The original file is left untouched; delete it once everything runs through sshvault.",
		Examples: []string{
			"sshvault import ~/.ssh/id_ed25519 --name server --hosts server.example.com",
			"sshvault import ~/.ssh/id_ed25519 --name personal --hosts cloud.example.com,github.com --alias cloud.example.com=cloud",
		}},
	{Name: "list", Group: groupKeys,
		Summary:  "list the keys in the vault",
		Details:  "Shows name, type, fingerprint, hosts and comment without unlocking (no Touch ID, not verified).",
		Examples: []string{"sshvault list", "sshvault list --json"}},
	{Name: "pubkey", Args: "NAME", Group: groupKeys,
		Summary:  "print a key's verified public key",
		Details:  "Prints the public key as an authorized_keys line. Unlocks the vault on purpose: only a verified key should end up in authorized_keys on a server.",
		Examples: []string{"sshvault pubkey server >> authorized_keys"}},
	{Name: "export", Args: "NAME", Group: groupKeys,
		Summary:  "write a private key to a file",
		Details:  "Writes the key in OpenSSH format to a new file (mode 0600, never stdout). A passphrase is optional: you are asked for one, empty means unencrypted. Every export is logged and shown as a notification.",
		Examples: []string{"sshvault export github --out ~/github_key", "sshvault export github --out ~/github_key --no-passphrase"}},
	{Name: "rm", Args: "NAME|ID", Group: groupKeys,
		Summary:  "remove a key from the vault",
		Details:  "Approval rules on this Mac that name the key are removed with it (the config file is then rewritten without comments), so a new key with the same name does not inherit them. Rules with patterns stay, and so do rules on other Macs.",
		Examples: []string{"sshvault rm old-server"}},
	{Name: "rename", Args: "NAME|ID NEW", Group: groupKeys,
		Summary:  "give a key a new name",
		Details:  "Key, comment, hosts and aliases stay. Approval rules on this Mac that name the key follow it, with their until-lock confirmations (the config file is rewritten without comments); other Macs keep their rules under the old name. Refused while a rule still names NEW.",
		Examples: []string{"sshvault rename github github-personal"}},
	{Name: "verify", Group: groupKeys,
		Summary:  "unlock the vault and check every entry",
		Details:  "Checks the manifest HMAC, the counter, every entry's hash and decryption, and reports unknown files.",
		Examples: []string{"sshvault verify"}},

	{Name: "hosts", Args: "NAME", Group: groupHosts,
		Summary: "show or change the hosts a key is restricted to",
		Details: "A key with hosts is only offered to and only signs for those hosts (host name patterns or SHA256: host key fingerprints). --alias gives a host ssh_config aliases (HOST=ALIAS, repeat the host for more): short names, or a second account on the same service; a host with aliases is selected only through them. Without options, shows the current assignment. Host lists are comma-separated; quote patterns with *.",
		Examples: []string{
			"sshvault hosts prod --add '*.prod.example.com,db.example.com'",
			"sshvault hosts prod --remove db.example.com",
			"sshvault hosts github-work --alias github.com=github-work",
			"sshvault hosts personal --alias cloud.example.com=cloud,cloud.example.com=ce",
			"sshvault hosts personal --alias cloud.example.com=",
			"sshvault hosts prod --clear",
		}},
	{Name: "ssh-config", Group: groupHosts,
		Summary:  "regenerate ~/.ssh/sshvault/config",
		Details:  "Writes ~/.ssh/sshvault/config and one .pub file per key with hosts, from the verified vault. Happens automatically after keygen, import, rm, hosts and whenever the agent unlocks. Use it from the top of ~/.ssh/config: Include ~/.ssh/sshvault/config",
		Examples: []string{"sshvault ssh-config"}},

	{Name: "device rm", Args: "NAME|ID", Group: groupDevices,
		Summary:  "remove another Mac from the vault",
		Details:  "Removes a device's wrapped vault key. If that Mac knew the vault key already (lost or stolen while unlocked), also run 'sshvault rotate'.",
		Examples: []string{"sshvault device rm \"Old MacBook\""}},
	{Name: "rotate", Group: groupDevices,
		Summary:  "create a new vault key (after losing a Mac)",
		Details:  "Re-encrypts all keys under a new vault key, wraps it for all remaining Macs and creates a new recovery passphrase. A local backup of the old state is kept. Other Macs then run 'sshvault rebind'.",
		Examples: []string{"sshvault rotate"}},
	{Name: "reset", Group: groupDevices,
		Summary:  "remove sshvault's local data from this Mac",
		Details:  "Deletes this Mac's device key (also from the keychain), its binding to the vault and the local settings, after a confirmation. The vault in iCloud Drive is not touched. Use it before uninstalling if this Mac should leave the vault, and remove the Mac on another one with 'sshvault device rm'.",
		Examples: []string{"sshvault reset"}},
	{Name: "rebind", Group: groupDevices,
		Summary:  "accept a rotated vault key on this Mac",
		Details:  "After a rotation on another Mac: shows the new vault fingerprint; confirm only if the rotating Mac shows the same one.",
		Examples: []string{"sshvault rebind"}},

	{Name: "agent", Group: groupAgent,
		Summary:  "run the SSH agent",
		Details:  "Normally started at login: by the app (the switch in the menu bar popover), the LaunchAgent of scripts/install.sh, or 'brew services start sshvault'. Settings in ~/Library/Application Support/sshvault/config: approve-for, notify (after every signature), notify-unlock (when the vault is unlocked and locked again), host and key rules.",
		Examples: []string{"sshvault agent -v"}},
	{Name: "config", Group: groupAgent,
		Summary:  "show or replace the approval settings",
		Details:  "Shows approve-for, notify, notify-unlock and the approval rules from ~/Library/Application Support/sshvault/config. A rule approves a tool for a key and host (match key K host H app A program P), and the app makes them from the activity. --set-json replaces the settings with JSON from stdin (the fields of --json, durations in seconds, at most 15 minutes, or until_lock in a rule), writes the file without comments and makes the running agent reload it. A rule with approve-for until-lock lasts until the screen locks, but only once confirmed with Touch ID: --set-json asks for new ones, --confirm for all of them (after editing the file by hand or rotating the vault key). Until then it counts as 15 minutes. --allow adds one rule in front, or replaces the one with the same criteria: this is what the buttons of a signature notification run.",
		Examples: []string{"sshvault config", "sshvault config --json", "sshvault config --json | sshvault config --set-json", "sshvault config --confirm"}},
	{Name: "lock", Group: groupAgent,
		Summary:  "lock the running agent now",
		Details:  "Drops all remembered approvals and the vault key in the running agent, as a screen lock does. The next signature asks for Touch ID again.",
		Examples: []string{"sshvault lock"}},
	{Name: "test-notification", Group: groupAgent,
		Summary:  "show a test notification",
		Details:  "Shows a notice the way signatures are shown: as sshvault, removed from Notification Center after a few seconds. The first notification asks macOS for permission. Without the app (formula, make build) notifications go through osascript and appear as Script Editor.",
		Examples: []string{"sshvault test-notification"}},
	{Name: "log", Group: groupAgent,
		Summary:  "show the signature log",
		Details:  "Shows the last entries of sign.log: signatures, refusals and exports with key, host and program. Read locally, no Touch ID. --clear empties the log down to one line that records who cleared it, and shows a notification.",
		Examples: []string{"sshvault log", "sshvault log -n 0 --json", "sshvault log --clear"}},
	{Name: "version", Group: groupAgent,
		Summary:  "print the version",
		Examples: []string{"sshvault version"}},
}

func lookup(name string) *command {
	for i := range commands {
		if commands[i].Name == name {
			return &commands[i]
		}
	}
	return nil
}

// errHelpShown: the command printed its help because of -h/--help. Exit code 0.
var errHelpShown = errors.New("help shown")

// usageError: wrong arguments or options. main prints it with a pointer to the help, exit 2.
type usageError struct {
	cmd, msg string
}

func (e usageError) Error() string { return e.msg }

func argsError(fs *flag.FlagSet, format string, a ...any) error {
	return usageError{cmd: fs.Name(), msg: fmt.Sprintf(format, a...)}
}

// newFlags creates the FlagSet for a command; its name must match the command's Name.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse allows options before and after positional arguments (sshvault rm NAME -v).
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	// Everything after "--" is positional, even if it starts with "-" (key names from the app).
	var rest []string
	for i, a := range args {
		if a == "--" {
			args, rest = args[:i], args[i+1:]
			break
		}
	}
	positional, err := parseFlags(fs, args)
	return append(positional, rest...), err
}

func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				printCommandHelp(os.Stdout, fs)
				return nil, errHelpShown
			}
			return nil, usageError{cmd: fs.Name(), msg: flagMessage(err)}
		}
		args = fs.Args()
		if len(args) == 0 {
			return positional, nil
		}
		positional = append(positional, args[0])
		args = args[1:]
	}
}

// noArgs parses and rejects positional arguments.
func noArgs(fs *flag.FlagSet, args []string) error {
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return argsError(fs, "unexpected argument %q", pos[0])
	}
	return nil
}

func printCommandHelp(w io.Writer, fs *flag.FlagSet) {
	c := lookup(fs.Name())
	if c == nil {
		c = &command{Name: fs.Name()}
	}
	usage := "sshvault " + c.Name
	if c.Args != "" {
		usage += " " + c.Args
	}
	hasFlags := false
	fs.VisitAll(func(*flag.Flag) { hasFlags = true })
	if hasFlags {
		usage += " [options]"
	}
	fmt.Fprintf(w, "Usage: %s\n\n", usage)
	if c.Summary != "" {
		fmt.Fprintf(w, "%s%s.\n", strings.ToUpper(c.Summary[:1]), c.Summary[1:])
	}
	if c.Details != "" {
		fmt.Fprintf(w, "\n%s\n", wrap(c.Details, 80))
	}
	if hasFlags {
		fmt.Fprintf(w, "\nOptions:\n")
		var rows [][2]string
		width := 0
		fs.VisitAll(func(f *flag.Flag) {
			typ, text := flag.UnquoteUsage(f)
			left := "--" + f.Name
			if typ != "" {
				left += " " + placeholder(f.Name)
			}
			if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
				text += fmt.Sprintf(" (default %s)", f.DefValue)
			}
			rows = append(rows, [2]string{left, text})
			width = max(width, len(left))
		})
		for _, r := range rows {
			fmt.Fprintf(w, "  %-*s  %s\n", width, r[0], r[1])
		}
	}
	if len(c.Examples) > 0 {
		fmt.Fprintf(w, "\nExamples:\n")
		for _, e := range c.Examples {
			fmt.Fprintf(w, "  %s\n", e)
		}
	}
}

func printOverview(w io.Writer) {
	fmt.Fprintf(w, "sshvault – SSH agent with an encrypted iCloud vault and Touch ID approval\n\nUsage: sshvault COMMAND [options]\n")
	width := 0
	for _, c := range commands {
		width = max(width, len(c.Name))
	}
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s:\n", g)
		for _, c := range commands {
			if c.Group == g {
				fmt.Fprintf(w, "  %-*s  %s\n", width, c.Name, c.Summary)
			}
		}
	}
	fmt.Fprint(w, `
Run 'sshvault help COMMAND' or 'sshvault COMMAND --help' for details,
'sshvault help environment' for paths and environment variables.
`)
}

const environmentHelp = `Paths:
  ~/Library/Mobile Documents/com~apple~CloudDocs/sshvault   the vault (iCloud Drive)
  ~/Library/Application Support/sshvault                    device key, state, config, sign.log, agent.sock
  ~/Library/Application Support/sshvault/config             approval settings (approve-for, notify, host, key)
  ~/.ssh/sshvault/config                                    generated ssh config (Include it in ~/.ssh/config)
  ~/.ssh/sshvault.sock                                      symlink to the agent socket

Environment variables (for tests and special setups):
  SSHVAULT_VAULT        vault folder
  SSHVAULT_HOME         local folder for device key, state and socket (also the generated
                        ssh config, then in $SSHVAULT_HOME/ssh instead of ~/.ssh/sshvault)
  SSHVAULT_DEVICE_NAME  name of this Mac when creating the device key (default: computer name)
  SSHVAULT_SE           path to the helper sshvault-se (tests only; default: next to sshvault)
`

// cmdHelp: sshvault help [COMMAND|environment]
func cmdHelp(args []string) error {
	name := strings.Join(args, " ")
	switch name {
	case "":
		printOverview(os.Stdout)
		return nil
	case "environment", "env":
		fmt.Print(environmentHelp)
		return nil
	case "recovery", "device":
		fmt.Printf("'sshvault %s' has subcommands:\n", name)
		for _, c := range commands {
			if strings.HasPrefix(c.Name, name+" ") {
				fmt.Printf("  sshvault %-16s %s\n", c.Name, c.Summary)
			}
		}
		return nil
	}
	if lookup(name) == nil {
		return usageError{cmd: "help", msg: fmt.Sprintf("unknown command %q", name)}
	}
	run := commandFuncs()[args[0]]
	return run(append(args[1:], "--help"))
}

// wrap breaks text into lines of at most width characters.
func wrap(text string, width int) string {
	var b strings.Builder
	line := 0
	for _, word := range strings.Fields(text) {
		if line > 0 && line+1+len(word) > width {
			b.WriteByte('\n')
			line = 0
		} else if line > 0 {
			b.WriteByte(' ')
			line++
		}
		b.WriteString(word)
		line += len(word)
	}
	return b.String()
}

// wrongArgs reports missing or extra positional arguments.
func wrongArgs(fs *flag.FlagSet) error {
	if c := lookup(fs.Name()); c != nil && c.Args != "" {
		return argsError(fs, "expected %s", c.Args)
	}
	return argsError(fs, "unexpected arguments")
}

// placeholder names the value of an option in the help.
func placeholder(flagName string) string {
	switch flagName {
	case "hosts", "add", "remove":
		return "H,H"
	case "pub", "out":
		return "FILE"
	case "socket", "control", "log":
		return "PATH"
	case "comment":
		return "TEXT"
	default:
		return strings.ToUpper(flagName)
	}
}

// flagMessage rewrites the flag package's errors to the double-dash style used everywhere else.
func flagMessage(err error) string {
	msg := err.Error()
	for prefix, repl := range map[string]string{
		"flag provided but not defined: -": "unknown option --",
		"flag needs an argument: -":        "option needs a value: --",
	} {
		if rest, ok := strings.CutPrefix(msg, prefix); ok {
			return repl + rest
		}
	}
	return msg
}
