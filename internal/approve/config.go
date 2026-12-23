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

	"sshvault/internal/i18n"
)

// Config is ~/Library/Application Support/sshvault/config (local, not in iCloud: otherwise
// an attacker with iCloud access could raise the approval duration). Syntax like ssh_config:
//
//	approve-for 1m          # default
//	notify yes
//	notify-unlock no        # default
//
//	match key veyq-ro host github.com app Claude program git
//	  approve-for until-lock
//	  notify no
//
// Rules approve a tool (program and app) for a key and host (DESIGN.md, "Approval rules").
// They come from the activity (sign.log): the app and AllowFor turn an entry into a rule, so
// nobody has to type paths and names. A rule matches if all of its criteria match; if several
// match, the stricter value wins: the shorter approve-for, and notify yes over no. The
// defaults at the top apply to what no matching rule sets. Upper limit 15 minutes, or
// until-lock once confirmed with the vault key (config.mac).
//
// Files from before (host and key rules with several patterns) are still read: each pattern
// becomes a rule with that one criterion, and the next write stores them as match rules.
type Config struct {
	ApproveFor time.Duration
	Notify     bool
	// NotifyUnlock shows a notification when the agent unlocks the vault and when a screen
	// lock closes it again (notify-unlock, default no).
	NotifyUnlock bool
	rules        []rule
	// Confirmations from config.mac: rule ID → HMAC with a key from the vault key. Only the
	// agent can check them, and only while the vault is unlocked.
	Confirmations map[string][]byte
}

// Criteria of a rule; empty means any. Patterns are globs.
type Criteria struct {
	Key     string `json:"key,omitempty"`     // name in the vault
	Host    string `json:"host,omitempty"`    // name from known_hosts, or a SHA256: host key fingerprint
	App     string `json:"app,omitempty"`     // app name (in /Applications) or path of the .app
	Program string `json:"program,omitempty"` // program name (system and Homebrew folders) or path
}

type rule struct {
	Criteria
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

func DefaultConfig() *Config {
	return &Config{ApproveFor: DefaultApproveFor, Notify: true}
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

func ParseConfig(r io.Reader) (*Config, error) {
	c := DefaultConfig()
	var block []int // rules the settings below belong to (a legacy line can make several)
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
		case "match":
			var cr Criteria
			if err := cr.parse(args); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			c.rules = append(c.rules, rule{Criteria: cr})
			block = []int{len(c.rules) - 1}
		case "host", "key": // before match rules: one rule per pattern
			if len(args) == 0 {
				return nil, fmt.Errorf("line %d: %s without pattern", n, kw)
			}
			block = nil
			for _, p := range args {
				cr := Criteria{}
				if err := cr.set(kw, p); err != nil {
					return nil, fmt.Errorf("line %d: %w", n, err)
				}
				c.rules = append(c.rules, rule{Criteria: cr})
				block = append(block, len(c.rules)-1)
			}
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
			for _, i := range block {
				c.rules[i].approveFor, c.rules[i].hasApprove = d, true
			}
		case "notify":
			if len(args) != 1 || (args[0] != "yes" && args[0] != "no") {
				return nil, fmt.Errorf("line %d: notify yes|no", n)
			}
			if block == nil {
				c.Notify = args[0] == "yes"
				continue
			}
			for _, i := range block {
				c.rules[i].notify, c.rules[i].hasNotify = args[0] == "yes", true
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
	for _, r := range c.rules {
		if !r.hasApprove && !r.hasNotify {
			return nil, fmt.Errorf("rule %q without approve-for or notify", r.id())
		}
	}
	return c, nil
}

// parse reads "key K host H app A program P" (any order, each at most once, at least one).
func (cr *Criteria) parse(args []string) error {
	if len(args) == 0 || len(args)%2 != 0 {
		return errors.New("match needs pairs: key NAME, host NAME, app NAME, program NAME")
	}
	seen := map[string]bool{}
	for i := 0; i < len(args); i += 2 {
		what := strings.ToLower(args[i])
		if seen[what] {
			return fmt.Errorf("match: %s twice", what)
		}
		seen[what] = true
		if err := cr.set(what, args[i+1]); err != nil {
			return err
		}
	}
	return nil
}

func (cr *Criteria) set(what, pattern string) error {
	p, err := checkPattern(what, pattern)
	if err != nil {
		return err
	}
	switch what {
	case "key":
		cr.Key = p
	case "host":
		cr.Host = p
	case "app":
		cr.App = p
	case "program":
		cr.Program = p
	default:
		return fmt.Errorf("match: unknown criterion %q (key, host, app, program)", what)
	}
	return nil
}

// validate checks criteria from JSON like the file parser does.
func (cr Criteria) validate() (Criteria, error) {
	var out Criteria
	if cr == (Criteria{}) {
		return out, errors.New("rule without key, host, app or program")
	}
	for what, p := range map[string]string{"key": cr.Key, "host": cr.Host, "app": cr.App, "program": cr.Program} {
		if p == "" {
			continue
		}
		if err := out.set(what, p); err != nil {
			return out, err
		}
	}
	return out, nil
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
// only in app and program patterns (app names, paths), never quotes, # or line breaks.
func checkPattern(what, p string) (string, error) {
	bad, desc := " \t\r\n#\"", "no spaces, quotes or #"
	if what == "app" || what == "program" {
		bad, desc = "\t\r\n#\"", "no tabs, quotes, # or line breaks"
	}
	if strings.TrimSpace(p) == "" || strings.ContainsAny(p, bad) {
		return "", fmt.Errorf("%s %q: not empty, %s", what, p, desc)
	}
	if _, err := path.Match(p, ""); err != nil {
		return "", fmt.Errorf("%s %q: %w", what, p, err)
	}
	if what == "host" && !strings.HasPrefix(p, "SHA256:") {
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

// id is the rule's canonical text ("match key veyq-ro host github.com"): its line in the file
// and the name under which config.mac keeps its confirmation.
func (cr Criteria) id() string {
	parts := []string{"match"}
	for _, kv := range [][2]string{{"key", cr.Key}, {"host", cr.Host}, {"app", cr.App}, {"program", cr.Program}} {
		if kv[1] != "" {
			parts = append(parts, kv[0], quotePattern(kv[1]))
		}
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
// UntilLockCriteria returns what the until-lock rules match, in the order of UntilLockRules.
func (c *Config) UntilLockCriteria() []Criteria {
	var out []Criteria
	for _, r := range c.rules {
		if r.hasApprove && r.approveFor == UntilLock {
			out = append(out, r.Criteria)
		}
	}
	return out
}

// ID is the rule's line in the config file (“match key veyq host github.com …”), which also
// names its confirmation in config.mac.
func (cr Criteria) ID() string { return cr.id() }

// Words names a rule's tool, key and host for a dialog or (note) a notification:
// “git (Claude)”, “the key “veyq””, “github.com”. Paths in the home folder are shortened to ~.
func (cr Criteria) Words(lang string, note bool) (tool, key, host string) {
	switch {
	case cr.Program != "" && cr.App != "":
		tool = shortPath(cr.Program) + " (" + shortPath(cr.App) + ")"
	case cr.Program != "":
		tool = shortPath(cr.Program)
	case cr.App != "":
		tool = shortPath(cr.App)
	case note:
		tool = i18n.T(lang, i18n.NoteAnyProgram)
	default:
		tool = i18n.T(lang, i18n.RuleAnyProgram)
	}
	key = i18n.T(lang, i18n.RuleAnyKey)
	if cr.Key != "" {
		key = i18n.T(lang, i18n.RuleTheKey, printable(cr.Key))
	}
	host = i18n.T(lang, i18n.RuleAnyHost)
	if cr.Host != "" {
		host = cr.Host
	}
	return tool, key, host
}

func (c *Config) UntilLockRules() []string {
	var ids []string
	for _, r := range c.rules {
		if r.hasApprove && r.approveFor == UntilLock {
			ids = append(ids, r.id())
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
	Ruled      bool // a matching rule sets ApproveFor
	// Unconfirmed lists until-lock rules that matched without a valid confirmation; they
	// counted as MaxApproveFor.
	Unconfirmed []string
}

// Decide applies the rules. confirmed checks a rule's stored MAC (nil: nothing is confirmed,
// e.g. while the vault is locked).
func (c *Config) Decide(t Target, confirmed func(id string, mac []byte) bool) Decision {
	dec := Decision{ApproveFor: c.ApproveFor, Notify: c.Notify}
	var approveSet, notifySet bool
	for _, r := range c.rules {
		if !r.matches(t) {
			continue
		}
		if r.hasApprove {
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
			approveSet, dec.Ruled = true, true
		}
		if r.hasNotify {
			if !notifySet {
				dec.Notify = r.notify
			} else {
				dec.Notify = dec.Notify || r.notify
			}
			notifySet = true
		}
	}
	return dec
}

// durationRules are the rules that set how long t is approved.
func (c *Config) durationRules(t Target) []Criteria {
	out := []Criteria{}
	for _, r := range c.rules {
		if r.hasApprove && r.matches(t) {
			out = append(out, r.Criteria)
		}
	}
	return out
}

// ApproveForRequest is Decide for a host and key only, without confirmations.
func (c *Config) ApproveForRequest(hostNames []string, hostFP, keyName string) time.Duration {
	return c.Decide(Target{HostNames: hostNames, HostFP: hostFP, Key: keyName}, nil).ApproveFor
}

func (cr Criteria) matches(t Target) bool {
	if cr.Key != "" {
		if ok, _ := path.Match(cr.Key, t.Key); !ok {
			return false
		}
	}
	if cr.Host != "" && !matchHost(cr.Host, t.HostNames, t.HostFP) {
		return false
	}
	if cr.App != "" {
		app := t.Process.AppPath
		if app == "" || !matchNameOrPath(cr.App, app, strings.TrimSuffix(filepath.Base(app), ".app"), trustedApp(app)) {
			return false
		}
	}
	if cr.Program != "" {
		prog := t.Process.ProgramPath
		if prog == "" || !matchNameOrPath(cr.Program, prog, filepath.Base(prog), trustedProgram(prog)) {
			return false
		}
	}
	return true
}

func matchHost(p string, names []string, fp string) bool {
	if fp == "" {
		return false // unknown host: no host rule applies
	}
	if strings.HasPrefix(p, "SHA256:") {
		return p == fp
	}
	for _, n := range names {
		if ok, _ := path.Match(p, n); ok {
			return true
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

// AllowFor proposes the rule criteria for a log entry: exactly this key, host, app and program.
// Names where the dialog shows names (apps in /Applications, programs in system folders),
// full paths otherwise. nil for entries that are not signature requests.
func AllowFor(l LogLine) *Criteria {
	if (l.Result != "signed" && l.Result != "denied") || l.Key == "" {
		return nil
	}
	cr := Criteria{Key: l.Key, Host: l.Host}
	if cr.Host == "" {
		cr.Host = l.HostFP
	}
	switch {
	case l.AppPath != "" && trustedApp(l.AppPath):
		cr.App = strings.TrimSuffix(filepath.Base(l.AppPath), ".app")
	case l.AppPath != "":
		cr.App = l.AppPath
	default:
		cr.App = fromDisplay(l.App) // entries from before app_path
	}
	switch {
	case l.ProgramPath != "" && trustedProgram(l.ProgramPath):
		cr.Program = filepath.Base(l.ProgramPath)
	case l.ProgramPath != "":
		cr.Program = l.ProgramPath
	case l.Program != "unknown program":
		cr.Program = fromDisplay(l.Program)
	}
	out, err := cr.validate()
	if err != nil {
		return nil
	}
	return &out
}

// fromDisplay turns a name as the dialog showed it back into a pattern: "~/x" into the path.
func fromDisplay(s string) string {
	if strings.HasPrefix(s, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + s[1:]
		}
		return ""
	}
	return s
}
