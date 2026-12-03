package approve

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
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
//	key veyq-ro
//	  approve-for until-lock
//	  notify no
//
//	app Claude "IntelliJ IDEA" /Users/me/Apps/Tool.app
//	  approve-for 5m
//
//	program git
//	  notify no
//
// Rules for hosts, keys, apps and programs (DESIGN.md, "Approval rules"). Within one kind, the
// first matching rule that sets a value applies; across kinds the stricter value wins: the
// shorter approve-for, and notify yes over no. The defaults at the top apply to what no
// matching rule sets. Upper limit 15 minutes, or until-lock in a rule once it is confirmed
// with the vault key (config.mac).
type Config struct {
	ApproveFor time.Duration
	Notify     bool
	// NotifyUnlock shows a notification when the agent unlocks the vault and when a screen
	// lock closes it again (notify-unlock, default yes).
	NotifyUnlock bool
	hosts        []rule
	keys         []rule
	apps         []rule
	programs     []rule
	// Confirmations from config.mac: rule ID → HMAC with a key from the vault key. Only the
	// agent can check them, and only while the vault is unlocked.
	Confirmations map[string][]byte
}

type rule struct {
	kind       string // host, key, app, program
	patterns   []string
	approveFor time.Duration // UntilLock possible
	hasApprove bool
	notify     bool
	hasNotify  bool
}

const (
	DefaultApproveFor = time.Minute
	MaxApproveFor     = 15 * time.Minute
	// UntilLock: the approval lasts until the screen locks (only in rules, only confirmed).
	UntilLock = time.Duration(math.MaxInt64)
)

// ruleKinds in the order of the file.
var ruleKinds = []string{"host", "key", "app", "program"}

func DefaultConfig() *Config {
	return &Config{ApproveFor: DefaultApproveFor, Notify: true, NotifyUnlock: true}
}

// LoadConfig reads the file and its confirmations (file.mac); if the file is missing, the
// defaults apply.
func LoadConfig(file string) (*Config, error) {
	c, err := loadRules(file)
	if err != nil {
		return nil, err
	}
	if c.Confirmations, err = LoadConfirmations(file); err != nil {
		return nil, err
	}
	return c, nil
}

func loadRules(file string) (*Config, error) {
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

func (c *Config) rules(kind string) *[]rule {
	switch kind {
	case "host":
		return &c.hosts
	case "key":
		return &c.keys
	case "app":
		return &c.apps
	default:
		return &c.programs
	}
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
		fields, err := splitFields(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if len(fields) == 0 {
			continue
		}
		kw, args := strings.ToLower(fields[0]), fields[1:]
		switch kw {
		case "host", "key", "app", "program":
			if len(args) == 0 {
				return nil, fmt.Errorf("line %d: %s without pattern", n, kw)
			}
			r := rule{kind: kw}
			for _, p := range args {
				p, err := checkPattern(kw, p)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", n, err)
				}
				r.patterns = append(r.patterns, p)
			}
			list := c.rules(kw)
			*list = append(*list, r)
			block = &(*list)[len(*list)-1]
		case "approve-for":
			if len(args) != 1 {
				return nil, fmt.Errorf("line %d: approve-for needs exactly one value", n)
			}
			if block == nil {
				d, err := parseDuration(args[0])
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", n, err)
				}
				c.ApproveFor = d
				continue
			}
			d := UntilLock
			if args[0] != "until-lock" {
				if d, err = parseDuration(args[0]); err != nil {
					return nil, fmt.Errorf("line %d: %w (or until-lock)", n, err)
				}
			}
			block.approveFor, block.hasApprove = d, true
		case "notify":
			if len(args) != 1 || (args[0] != "yes" && args[0] != "no") {
				return nil, fmt.Errorf("line %d: notify yes|no", n)
			}
			if block != nil {
				block.notify, block.hasNotify = args[0] == "yes", true
			} else {
				c.Notify = args[0] == "yes"
			}
		case "notify-unlock":
			if block != nil {
				return nil, fmt.Errorf("line %d: notify-unlock only globally, not in a rule", n)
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
	for _, kind := range ruleKinds {
		for _, r := range *c.rules(kind) {
			if !r.hasApprove && !r.hasNotify {
				return nil, fmt.Errorf("rule %q without approve-for or notify", r.id())
			}
		}
	}
	return c, nil
}

// splitFields splits a line at spaces; "double quotes" keep spaces in one field (app names).
func splitFields(line string) ([]string, error) {
	var fields []string
	for {
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			return fields, nil
		}
		if line[0] == '"' {
			end := strings.IndexByte(line[1:], '"')
			if end < 0 {
				return nil, errors.New("missing closing quote")
			}
			fields = append(fields, line[1:1+end])
			line = line[2+end:]
			continue
		}
		end := strings.IndexAny(line, " \t")
		if end < 0 {
			end = len(line)
		}
		if strings.ContainsRune(line[:end], '"') {
			return nil, fmt.Errorf("quote inside %q", line[:end])
		}
		fields = append(fields, line[:end])
		line = line[end:]
	}
}

// checkPattern validates a pattern (file and JSON alike) and normalises host names. Spaces
// only in app and program patterns (app names), never quotes, # or line breaks.
func checkPattern(kind, p string) (string, error) {
	bad, what := " \t\r\n#\"", "no spaces, quotes or #"
	if kind == "app" || kind == "program" {
		bad, what = "\t\r\n#\"", "no tabs, quotes, # or line breaks"
	}
	if strings.TrimSpace(p) == "" || strings.ContainsAny(p, bad) {
		return "", fmt.Errorf("%s pattern %q: not empty, %s", kind, p, what)
	}
	if _, err := path.Match(p, ""); err != nil {
		return "", fmt.Errorf("%s pattern %q: %w", kind, p, err)
	}
	if kind == "host" && !strings.HasPrefix(p, "SHA256:") {
		p = strings.ToLower(p)
	}
	return p, nil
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

// id is the rule's canonical text ("key veyq-ro", `app "IntelliJ IDEA"`): the name under which
// config.mac keeps its confirmation.
func (r rule) id() string {
	parts := []string{r.kind}
	for _, p := range r.patterns {
		parts = append(parts, quotePattern(p))
	}
	return strings.Join(parts, " ")
}

func quotePattern(p string) string {
	if strings.ContainsAny(p, " ") {
		return `"` + p + `"`
	}
	return p
}

// UntilLockRules returns the IDs of the rules with approve-for until-lock.
func (c *Config) UntilLockRules() []string {
	var ids []string
	for _, kind := range ruleKinds {
		for _, r := range *c.rules(kind) {
			if r.hasApprove && r.approveFor == UntilLock {
				ids = append(ids, r.id())
			}
		}
	}
	return ids
}

// Target is what the rules look at: the host, the key name and the requesting process.
type Target struct {
	HostNames []string // from known_hosts
	HostFP    string   // fingerprint of the host key; empty for an unknown host
	Key       string   // name in the vault
	Process   Description
}

// Decision is what the rules say for one request.
type Decision struct {
	ApproveFor time.Duration // UntilLock possible
	Notify     bool
	// Unconfirmed lists until-lock rules that matched without a valid confirmation; they
	// counted as MaxApproveFor.
	Unconfirmed []string
}

// Decide applies the rules. confirmed checks a rule's stored MAC (nil: nothing is confirmed,
// e.g. while the vault is locked).
func (c *Config) Decide(t Target, confirmed func(id string, mac []byte) bool) Decision {
	dec := Decision{ApproveFor: c.ApproveFor, Notify: c.Notify}
	var approveSet, notifySet bool
	for _, kind := range ruleKinds {
		var gotApprove, gotNotify bool
		for _, r := range *c.rules(kind) {
			if gotApprove && gotNotify {
				break
			}
			if !r.matches(t) {
				continue
			}
			if r.hasApprove && !gotApprove {
				gotApprove = true
				d := r.approveFor
				if d == UntilLock {
					id := r.id()
					if mac, ok := c.Confirmations[id]; !ok || confirmed == nil || !confirmed(id, mac) {
						d = MaxApproveFor
						dec.Unconfirmed = append(dec.Unconfirmed, id)
					}
				}
				if !approveSet || d < dec.ApproveFor {
					dec.ApproveFor = d
				}
				approveSet = true
			}
			if r.hasNotify && !gotNotify {
				gotNotify = true
				if !notifySet {
					dec.Notify = r.notify
				} else {
					dec.Notify = dec.Notify || r.notify
				}
				notifySet = true
			}
		}
	}
	return dec
}

// ApproveForRequest is Decide for a host and key only, without confirmations.
func (c *Config) ApproveForRequest(hostNames []string, hostFP, keyName string) time.Duration {
	return c.Decide(Target{HostNames: hostNames, HostFP: hostFP, Key: keyName}, nil).ApproveFor
}

func (r rule) matches(t Target) bool {
	for _, p := range r.patterns {
		switch r.kind {
		case "host":
			if t.HostFP == "" {
				return false // unknown host: only default and other rules
			}
			if strings.HasPrefix(p, "SHA256:") {
				if p == t.HostFP {
					return true
				}
				continue
			}
			for _, n := range t.HostNames {
				if ok, _ := path.Match(p, n); ok {
					return true
				}
			}
		case "key":
			if ok, _ := path.Match(p, t.Key); ok {
				return true
			}
		case "app":
			app := t.Process.AppPath
			if app != "" && matchNameOrPath(p, app, strings.TrimSuffix(filepath.Base(app), ".app"), trustedApp(app)) {
				return true
			}
		case "program":
			prog := t.Process.ProgramPath
			if prog != "" && matchNameOrPath(p, prog, filepath.Base(prog), trustedProgram(prog)) {
				return true
			}
		}
	}
	return false
}

// matchNameOrPath: a pattern with a slash matches the full path; a bare name only matches
// where the dialog shows the bare name too (apps in /Applications, programs in system and
// Homebrew folders), so a Claude.app in ~/Downloads is not “Claude”.
func matchNameOrPath(pattern, fullPath, name string, trusted bool) bool {
	if strings.Contains(pattern, "/") {
		ok, _ := path.Match(pattern, fullPath)
		return ok
	}
	if !trusted {
		return false
	}
	ok, _ := path.Match(pattern, name)
	return ok
}
