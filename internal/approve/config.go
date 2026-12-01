package approve

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"
)

// Config is ~/Library/Application Support/sshvault/config (local, not in iCloud: otherwise
// an attacker with iCloud access could raise the approval duration). Syntax like ssh_config:
//
//	approve-for 1m          # default
//	notify yes
//	notify-unlock yes
//
//	host github.com *.github.com
//	  approve-for 5m
//
//	key prod
//	  approve-for 0
//
// If both a host and a key rule match, the shorter value applies. Within host or key
// rules, the first matching rule applies. Upper limit 15 minutes.
type Config struct {
	ApproveFor time.Duration
	Notify     bool
	// NotifyUnlock shows a notification when the agent unlocks the vault and when a screen
	// lock closes it again (notify-unlock, default yes).
	NotifyUnlock bool
	hosts        []rule
	keys         []rule
}

type rule struct {
	patterns   []string
	approveFor time.Duration
	set        bool
}

const (
	DefaultApproveFor = time.Minute
	MaxApproveFor     = 15 * time.Minute
)

func DefaultConfig() *Config {
	return &Config{ApproveFor: DefaultApproveFor, Notify: true, NotifyUnlock: true}
}

// LoadConfig reads the file; if it is missing, the defaults apply.
func LoadConfig(file string) (*Config, error) {
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := ParseConfig(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}

func ParseConfig(r io.Reader) (*Config, error) {
	c := DefaultConfig()
	var block *rule
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		kw, args := strings.ToLower(fields[0]), fields[1:]
		switch kw {
		case "host", "key":
			if len(args) == 0 {
				return nil, fmt.Errorf("line %d: %s without pattern", n, kw)
			}
			r := rule{patterns: args}
			if kw == "host" {
				for i := range r.patterns {
					if !strings.HasPrefix(r.patterns[i], "SHA256:") {
						r.patterns[i] = strings.ToLower(r.patterns[i])
					}
				}
				c.hosts = append(c.hosts, r)
				block = &c.hosts[len(c.hosts)-1]
			} else {
				c.keys = append(c.keys, r)
				block = &c.keys[len(c.keys)-1]
			}
		case "approve-for":
			if len(args) != 1 {
				return nil, fmt.Errorf("line %d: approve-for needs exactly one value", n)
			}
			d, err := parseDuration(args[0])
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			if block != nil {
				block.approveFor, block.set = d, true
			} else {
				c.ApproveFor = d
			}
		case "notify":
			if block != nil {
				return nil, fmt.Errorf("line %d: notify only globally, not in host/key", n)
			}
			if len(args) != 1 || (args[0] != "yes" && args[0] != "no") {
				return nil, fmt.Errorf("line %d: notify yes|no", n)
			}
			c.Notify = args[0] == "yes"
		case "notify-unlock":
			if block != nil {
				return nil, fmt.Errorf("line %d: notify-unlock only globally, not in host/key", n)
			}
			if len(args) != 1 || (args[0] != "yes" && args[0] != "no") {
				return nil, fmt.Errorf("line %d: notify-unlock yes|no", n)
			}
			c.NotifyUnlock = args[0] == "yes"
		default:
			return nil, fmt.Errorf("line %d: unknown keyword %q", n, fields[0])
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, rs := range [][]rule{c.hosts, c.keys} {
		for _, r := range rs {
			if !r.set {
				return nil, fmt.Errorf("rule %q without approve-for", strings.Join(r.patterns, " "))
			}
		}
	}
	return c, nil
}

func parseDuration(s string) (time.Duration, error) {
	if s == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("duration %q: e.g. 0, 30s, 1m, 5m", s)
	}
	if d < 0 || d > MaxApproveFor {
		return 0, fmt.Errorf("duration %q: allowed 0 to %v", s, MaxApproveFor)
	}
	return d, nil
}

// ApproveForRequest returns how long an approval stays valid. hostNames from known_hosts, hostFP
// the fingerprint of the host key (empty for an unknown host), keyName the name in the vault.
func (c *Config) ApproveForRequest(hostNames []string, hostFP, keyName string) time.Duration {
	hostRule := c.firstHost(hostNames, hostFP)
	keyRule := c.firstKey(keyName)
	switch {
	case hostRule != nil && keyRule != nil:
		return min(hostRule.approveFor, keyRule.approveFor)
	case hostRule != nil:
		return hostRule.approveFor
	case keyRule != nil:
		return keyRule.approveFor
	default:
		return c.ApproveFor
	}
}

func (c *Config) firstHost(names []string, fp string) *rule {
	if fp == "" {
		return nil // unknown host: only default and key rules
	}
	for i, r := range c.hosts {
		for _, p := range r.patterns {
			if strings.HasPrefix(p, "SHA256:") {
				if p == fp {
					return &c.hosts[i]
				}
				continue
			}
			for _, n := range names {
				if ok, _ := path.Match(p, n); ok {
					return &c.hosts[i]
				}
			}
		}
	}
	return nil
}

func (c *Config) firstKey(name string) *rule {
	for i, r := range c.keys {
		for _, p := range r.patterns {
			if ok, _ := path.Match(p, name); ok {
				return &c.keys[i]
			}
		}
	}
	return nil
}
