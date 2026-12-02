package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"sshvault/internal/i18n"
	"sshvault/internal/sshconfig"
	"sshvault/internal/vault"
)

// metaFlags adds --hosts and --alias to a command.
func metaFlags(fs *flag.FlagSet) (*string, *string) {
	hosts := fs.String("hosts", "", "comma-separated hosts the key is restricted to (github.com,*.example.com)")
	alias := fs.String("alias", "", "ssh_config aliases for hosts, HOST=ALIAS (comma-separated, a host may appear several times)")
	return hosts, alias
}

// meta builds the hosts and aliases given to keygen and import.
func meta(hosts, aliases string) (vault.Meta, error) {
	a, err := parseAliases(aliases)
	if err != nil {
		return vault.Meta{}, err
	}
	return vault.Meta{Hosts: parseHosts(hosts), Aliases: a}, nil
}

// parseAliases reads HOST=ALIAS pairs (comma or whitespace separated); a host may appear
// several times for several aliases. HOST= is kept with no aliases: "remove the aliases of
// HOST" for sshvault hosts.
func parseAliases(s string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, p := range parseHosts(s) {
		host, alias, ok := strings.Cut(p, "=")
		if !ok || host == "" || strings.Contains(alias, "=") {
			return nil, fmt.Errorf("sshvault: --alias takes HOST=ALIAS, e.g. --alias github.com=github-work (got %q)", p)
		}
		h := strings.ToLower(host)
		if alias == "" {
			if _, ok := out[h]; !ok {
				out[h] = nil
			}
			continue
		}
		out[h] = append(out[h], alias)
	}
	return out, nil
}

// editAliases keeps the current aliases of hosts that are still assigned (none with
// removeAll), then gives each host in set exactly its aliases there (none removes them).
func editAliases(current map[string][]string, hosts []string, set map[string][]string, removeAll bool) map[string][]string {
	out := map[string][]string{}
	if !removeAll {
		for h, a := range current {
			if slices.Contains(hosts, h) {
				out[h] = a
			}
		}
	}
	for h, a := range set {
		if len(a) == 0 {
			delete(out, h)
		} else {
			out[h] = a
		}
	}
	return out
}

// parseHosts reads a host list as given to --hosts, --add and --remove: separated by commas
// and/or whitespace, e.g. "github.com,*.example.com" or "github.com, *.example.com".
func parseHosts(s string) []string {
	var out []string
	for _, h := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		out = append(out, h)
	}
	return out
}

// editHosts applies --hosts (replace, if given), then --add and --remove to the current list.
func editHosts(current, set []string, setGiven bool, add, remove []string) ([]string, error) {
	out := append([]string(nil), current...)
	if setGiven {
		out = append([]string(nil), set...)
	}
	for _, h := range add {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	for _, h := range remove {
		i := slices.Index(out, h)
		if i < 0 {
			return nil, fmt.Errorf("sshvault: host %q is not assigned", h)
		}
		out = slices.Delete(out, i, i+1)
	}
	return out, nil
}

func describeMeta(i vault.Info) string {
	if len(i.Hosts) == 0 {
		return "any"
	}
	parts := make([]string, len(i.Hosts))
	for n, h := range i.Hosts {
		parts[n] = h
		if a := i.Aliases[h]; len(a) > 0 {
			parts[n] += " (alias " + strings.Join(a, " ") + ")"
		}
	}
	return strings.Join(parts, ",")
}

// sshConfigDir is ~/.ssh/sshvault; the agent socket is referenced through the symlink
// ~/.ssh/sshvault.sock if it exists (scripts/install.sh), else by its real path.
func sshConfigPaths(e *env) (dir, socket string) {
	home, _ := os.UserHomeDir()
	dir = filepath.Join(home, ".ssh", "sshvault")
	if os.Getenv("SSHVAULT_HOME") != "" {
		// Tests and extra setups with their own local folder must not overwrite the real one.
		dir = filepath.Join(e.home, "ssh")
	}
	socket = filepath.Join(e.home, "agent.sock")
	if _, err := os.Lstat(filepath.Join(home, ".ssh", "sshvault.sock")); err == nil {
		socket = "~/.ssh/sshvault.sock"
	}
	return dir, socket
}

// writeSSHConfig regenerates ~/.ssh/sshvault/config from the verified vault. Failures are
// reported but never fail the command that triggered them.
func writeSSHConfig(e *env, u *vault.Unlocked) (string, error) {
	infos, err := u.List()
	if err != nil && infos == nil {
		return "", err
	}
	keys := make([]sshconfig.Key, 0, len(infos))
	for _, i := range infos {
		keys = append(keys, sshconfig.Key{Name: i.Name, Comment: i.Comment, PublicKey: i.PublicKey, Hosts: i.Hosts, Aliases: i.Aliases})
	}
	dir, socket := sshConfigPaths(e)
	return filepath.Join(dir, "config"), sshconfig.Write(dir, socket, keys)
}

func refreshSSHConfig(e *env, u *vault.Unlocked) {
	if _, err := writeSSHConfig(e, u); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not update ~/.ssh/sshvault/config:", err)
	}
}

const includeHint = "Use it from the top of ~/.ssh/config:  Include ~/.ssh/sshvault/config"

// sshvault hosts NAME [--hosts H,H] [--add H,H] [--remove H,H] [--alias H=A,H=] [--no-alias] [--clear]
// Same host-list syntax as keygen and import (--hosts, commas). Without options it shows the
// current assignment.
func cmdHosts(args []string) error {
	fs := newFlags("hosts")
	set := fs.String("hosts", "", "replace the hosts (comma-separated)")
	add := fs.String("add", "", "add hosts (comma-separated)")
	remove := fs.String("remove", "", "remove hosts (comma-separated)")
	alias := fs.String("alias", "", "set aliases, HOST=ALIAS (comma-separated; HOST= removes one)")
	noAlias := fs.Bool("no-alias", false, "remove all aliases")
	clearAll := fs.Bool("clear", false, "remove all hosts and aliases (key usable for any host)")
	pos, perr := parse(fs, args)
	if perr != nil {
		return perr
	}
	setGiven := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "hosts" {
			setGiven = true
		}
	})
	if len(pos) > 1 {
		return argsError(fs, "give hosts with --hosts, --add or --remove (comma-separated), e.g. sshvault hosts %s --add %s", pos[0], strings.Join(pos[1:], ","))
	}
	if len(pos) != 1 {
		return wrongArgs(fs)
	}
	name := pos[0]
	setAliases, err := parseAliases(*alias)
	if err != nil {
		return err
	}
	change := setGiven || *add != "" || *remove != "" || *alias != "" || *noAlias || *clearAll
	if *clearAll && (setGiven || *add != "" || *remove != "" || *alias != "") {
		return argsError(fs, "--clear cannot be combined with other changes")
	}
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	reason := dialog(i18n.ShowHosts, name)
	if change {
		reason = dialog(i18n.ChangeHosts, name)
	}
	u, err := v.Unlock(reason)
	if err != nil {
		return err
	}
	defer u.Close()
	info, err := u.Find(name)
	if err != nil {
		return err
	}
	if change {
		var meta vault.Meta
		if !*clearAll {
			if meta.Hosts, err = editHosts(info.Hosts, parseHosts(*set), setGiven, parseHosts(*add), parseHosts(*remove)); err != nil {
				return err
			}
			// Host names are stored lower case; compare like that.
			lower := make([]string, len(meta.Hosts))
			for i, h := range meta.Hosts {
				lower[i] = strings.ToLower(h)
			}
			meta.Aliases = editAliases(info.Aliases, lower, setAliases, *noAlias)
		}
		if info, err = u.SetMeta(name, meta); err != nil {
			return err
		}
		refreshSSHConfig(e, u)
	}
	fmt.Printf("%s: %s\n", info.Name, describeMeta(info))
	return nil
}

// sshvault ssh-config: regenerate ~/.ssh/sshvault/config now.
func cmdSSHConfig(args []string) error {
	fs := newFlags("ssh-config")
	if err := noArgs(fs, args); err != nil {
		return err
	}
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock(dialog(i18n.UpdateSSHConf))
	if err != nil {
		return err
	}
	defer u.Close()
	path, err := writeSSHConfig(e, u)
	if err != nil {
		return err
	}
	fmt.Printf("Wrote %s\n%s\n", path, includeHint)
	return nil
}
