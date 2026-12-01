package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sshvault/internal/sshconfig"
	"sshvault/internal/vault"
)

// metaFlags adds --hosts and --alias to a command.
func metaFlags(fs *flag.FlagSet) (*string, *string) {
	hosts := fs.String("hosts", "", "comma-separated hosts the key is restricted to (github.com,*.example.com)")
	alias := fs.String("alias", "", "ssh_config alias for a second account on the same host (needs --hosts)")
	return hosts, alias
}

func parseHosts(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func describeMeta(i vault.Info) string {
	s := strings.Join(i.Hosts, ",")
	if i.Alias != "" {
		s += " (alias " + i.Alias + ")"
	}
	if s == "" {
		return "any"
	}
	return s
}

// sshConfigDir is ~/.ssh/sshvault; the agent socket is referenced through the symlink
// ~/.ssh/sshvault.sock if it exists (scripts/install.sh), else by its real path.
func sshConfigPaths(e *env) (dir, socket string) {
	home, _ := os.UserHomeDir()
	dir = filepath.Join(home, ".ssh", "sshvault")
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
		keys = append(keys, sshconfig.Key{Name: i.Name, Comment: i.Comment, PublicKey: i.PublicKey, Hosts: i.Hosts, Alias: i.Alias})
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

// sshvault hosts NAME [HOST...] [--alias A] [--no-alias] [--clear]
func cmdHosts(args []string) error {
	fs := flag.NewFlagSet("hosts", flag.ExitOnError)
	alias := fs.String("alias", "", "set the ssh_config alias")
	noAlias := fs.Bool("no-alias", false, "remove the alias")
	clearAll := fs.Bool("clear", false, "remove all hosts and the alias (key usable for any host)")
	pos := parse(fs, args)
	if len(pos) < 1 {
		usage()
	}
	name, hosts := pos[0], pos[1:]
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	change := len(hosts) > 0 || *alias != "" || *noAlias || *clearAll
	reason := fmt.Sprintf("show the hosts of the key “%s”", name)
	if change {
		reason = fmt.Sprintf("change the hosts of the key “%s”", name)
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
		meta := vault.Meta{Hosts: info.Hosts, Alias: info.Alias}
		if len(hosts) > 0 {
			meta.Hosts = hosts
		}
		if *alias != "" {
			meta.Alias = *alias
		}
		if *noAlias {
			meta.Alias = ""
		}
		if *clearAll {
			if len(hosts) > 0 || *alias != "" {
				return errors.New("sshvault: --clear cannot be combined with hosts or --alias")
			}
			meta = vault.Meta{}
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
	fs := flag.NewFlagSet("ssh-config", flag.ExitOnError)
	if len(parse(fs, args)) != 0 {
		usage()
	}
	e, v, err := boundVault()
	if err != nil {
		return err
	}
	u, err := v.Unlock("update the ssh config from the vault")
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
