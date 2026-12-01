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

// Config ist ~/Library/Application Support/sshvault/config (lokal, nicht in iCloud: sonst
// könnte ein Angreifer mit iCloud-Zugriff die Freigabedauer hochsetzen). Syntax wie ssh_config:
//
//	approve-for 1m          # Standard
//	notify yes
//
//	host github.com *.github.com
//	  approve-for 5m
//
//	key prod
//	  approve-for 0
//
// Treffen eine host- und eine key-Regel zu, gilt der kürzere Wert. Innerhalb von host bzw.
// key gilt die erste passende Regel. Obergrenze 15 Minuten.
type Config struct {
	ApproveFor time.Duration
	Notify     bool
	hosts      []rule
	keys       []rule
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

func DefaultConfig() *Config { return &Config{ApproveFor: DefaultApproveFor, Notify: true} }

// LoadConfig liest die Datei; fehlt sie, gelten die Standardwerte.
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
				return nil, fmt.Errorf("Zeile %d: %s ohne Muster", n, kw)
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
				return nil, fmt.Errorf("Zeile %d: approve-for braucht genau einen Wert", n)
			}
			d, err := parseDuration(args[0])
			if err != nil {
				return nil, fmt.Errorf("Zeile %d: %w", n, err)
			}
			if block != nil {
				block.approveFor, block.set = d, true
			} else {
				c.ApproveFor = d
			}
		case "notify":
			if block != nil {
				return nil, fmt.Errorf("Zeile %d: notify nur global, nicht in host/key", n)
			}
			if len(args) != 1 || (args[0] != "yes" && args[0] != "no") {
				return nil, fmt.Errorf("Zeile %d: notify yes|no", n)
			}
			c.Notify = args[0] == "yes"
		default:
			return nil, fmt.Errorf("Zeile %d: unbekannte Angabe %q", n, fields[0])
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, rs := range [][]rule{c.hosts, c.keys} {
		for _, r := range rs {
			if !r.set {
				return nil, fmt.Errorf("Regel %q ohne approve-for", strings.Join(r.patterns, " "))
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
		return 0, fmt.Errorf("Dauer %q: z. B. 0, 30s, 1m, 5m", s)
	}
	if d < 0 || d > MaxApproveFor {
		return 0, fmt.Errorf("Dauer %q: erlaubt 0 bis %v", s, MaxApproveFor)
	}
	return d, nil
}

// ApproveFor liefert, wie lange eine Freigabe gilt. hostNames aus known_hosts, hostFP der
// Fingerprint des Host-Keys (leer bei unbekanntem Host), keyName der Name im Tresor.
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
		return nil // unbekannter Host: nur Standard und key-Regeln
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
