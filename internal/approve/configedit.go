package approve

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Editing the configuration from the app (M6.2): JSON in and out, written back in canonical form.
// Durations are whole seconds.

// RuleJSON is a rule: its criteria and what it sets.
type RuleJSON struct {
	Criteria
	// ApproveFor in seconds; nil if the rule does not set it (only notify).
	ApproveFor *int `json:"approve_for,omitempty"`
	// UntilLock instead of ApproveFor: until the screen locks.
	UntilLock bool  `json:"until_lock,omitempty"`
	Notify    *bool `json:"notify,omitempty"`
	// Confirmed (output only, for until-lock rules): config.mac has a confirmation for the
	// rule. Not verified: that needs the vault key, which only the agent checks.
	Confirmed *bool `json:"confirmed,omitempty"`
}

type ConfigJSON struct {
	ApproveFor   int        `json:"approve_for"`
	Notify       bool       `json:"notify"`
	NotifyUnlock bool       `json:"notify_unlock"`
	Rules        []RuleJSON `json:"rules"`
}

func (c *Config) JSON() ConfigJSON {
	j := ConfigJSON{
		ApproveFor: int(c.ApproveFor / time.Second), Notify: c.Notify, NotifyUnlock: c.NotifyUnlock,
		Rules: make([]RuleJSON, 0, len(c.rules)),
	}
	for _, r := range c.rules {
		rj := RuleJSON{Criteria: r.Criteria}
		switch {
		case r.hasApprove && r.approveFor == UntilLock:
			rj.UntilLock = true
			_, ok := c.Confirmations[r.id()]
			rj.Confirmed = &ok
		case r.hasApprove:
			s := int(r.approveFor / time.Second)
			rj.ApproveFor = &s
		}
		if r.hasNotify {
			n := r.notify
			rj.Notify = &n
		}
		j.Rules = append(j.Rules, rj)
	}
	return j
}

// ConfigFromJSON validates like ParseConfig does for the file.
func ConfigFromJSON(j ConfigJSON) (*Config, error) {
	d, err := seconds(j.ApproveFor)
	if err != nil {
		return nil, fmt.Errorf("approve-for: %w", err)
	}
	c := &Config{ApproveFor: d, Notify: j.Notify, NotifyUnlock: j.NotifyUnlock}
	for _, rj := range j.Rules {
		cr, err := rj.Criteria.validate()
		if err != nil {
			return nil, err
		}
		r := rule{Criteria: cr}
		switch {
		case rj.UntilLock && rj.ApproveFor != nil:
			return nil, fmt.Errorf("%s: either approve_for or until_lock", r.id())
		case rj.UntilLock:
			r.approveFor, r.hasApprove = UntilLock, true
		case rj.ApproveFor != nil:
			if r.approveFor, err = seconds(*rj.ApproveFor); err != nil {
				return nil, fmt.Errorf("%s: %w", r.id(), err)
			}
			r.hasApprove = true
		}
		if rj.Notify != nil {
			r.notify, r.hasNotify = *rj.Notify, true
		}
		if !r.hasApprove && !r.hasNotify {
			return nil, fmt.Errorf("%s: no approve_for, until_lock or notify", r.id())
		}
		c.rules = append(c.rules, r)
	}
	return c, nil
}

// ParseAllowFor reads the duration of a rule: up to 15 minutes, or until-lock.
func ParseAllowFor(s string) (time.Duration, error) {
	if s == "until-lock" {
		return UntilLock, nil
	}
	return parseDuration(s)
}

// Allow puts a rule for exactly these criteria first and replaces one with the same criteria,
// whose notify setting stays (the app's "Allow This Tool" does the same with --set-json).
func (c *Config) Allow(cr Criteria, d time.Duration) error {
	cr, err := cr.validate()
	if err != nil {
		return err
	}
	if d != UntilLock && (d < 0 || d > MaxApproveFor) {
		return fmt.Errorf("allowed 0 to %v, or until-lock", MaxApproveFor)
	}
	added := rule{Criteria: cr, approveFor: d, hasApprove: true}
	rules := []rule{added}
	for _, r := range c.rules {
		if r.Criteria != cr {
			rules = append(rules, r)
		} else if r.hasNotify {
			rules[0].notify, rules[0].hasNotify = r.notify, true
		}
	}
	c.rules = rules
	return nil
}

// RenameKey follows a renamed key (sshvault rename): rules whose key criterion is exactly
// oldName get newName, everything else stays. It returns the changed rules, old ID → new ID,
// so that config.mac can carry their confirmations over. Nothing changes on an error:
//   - a rule already names newName literally, left over from a removed key: it would apply to
//     the renamed key from now on;
//   - rules need rewriting and newName cannot stand in a rule literally (space, quote, #, or a
//     glob character, which would turn the rule into a pattern).
func (c *Config) RenameKey(oldName, newName string) (map[string]string, error) {
	var hit []int
	for i, r := range c.rules {
		switch r.Key {
		case newName:
			return nil, fmt.Errorf("the rule %q already names the key %q (left over from a removed key?): remove it first", r.id(), newName)
		case oldName:
			hit = append(hit, i)
		}
	}
	if len(hit) == 0 {
		return map[string]string{}, nil
	}
	if _, err := checkPattern("key", newName); err != nil || strings.ContainsAny(newName, `*?[]\`) {
		return nil, fmt.Errorf("rules name the key %q, and %q cannot stand in a rule (no spaces, quotes, # or * ? [ ] \\)", oldName, newName)
	}
	renamed := map[string]string{}
	for _, i := range hit {
		before := c.rules[i].id()
		c.rules[i].Key = newName
		renamed[before] = c.rules[i].id()
	}
	return renamed, nil
}

// RemoveKey drops the rules whose key criterion is exactly name (sshvault rm) and returns their
// IDs: a new key with the same name must not inherit them. Patterns stay, they were never about
// this key alone.
func (c *Config) RemoveKey(name string) []string {
	var gone []string
	kept := make([]rule, 0, len(c.rules))
	for _, r := range c.rules {
		if name != "" && r.Key == name {
			gone = append(gone, r.id())
		} else {
			kept = append(kept, r)
		}
	}
	c.rules = kept
	return gone
}

func seconds(n int) (time.Duration, error) {
	d := time.Duration(n) * time.Second
	if n < 0 || d > MaxApproveFor {
		return 0, fmt.Errorf("allowed 0 to %v", MaxApproveFor)
	}
	return d, nil
}

// Format writes the configuration in the file syntax (without comments).
func (c *Config) Format() string {
	var b strings.Builder
	b.WriteString("# sshvault configuration (written by 'sshvault config', comments are not kept)\n")
	fmt.Fprintf(&b, "approve-for %s\n", formatDuration(c.ApproveFor))
	fmt.Fprintf(&b, "notify %s\n", yesNo(c.Notify))
	fmt.Fprintf(&b, "notify-unlock %s\n", yesNo(c.NotifyUnlock))
	for _, r := range c.rules {
		fmt.Fprintf(&b, "\n%s\n", r.id())
		if r.hasApprove {
			fmt.Fprintf(&b, "  approve-for %s\n", formatDuration(r.approveFor))
		}
		if r.hasNotify {
			fmt.Fprintf(&b, "  notify %s\n", yesNo(r.notify))
		}
	}
	return b.String()
}

func formatDuration(d time.Duration) string {
	switch {
	case d == UntilLock:
		return "until-lock"
	case d == 0:
		return "0"
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return fmt.Sprintf("%ds", d/time.Second)
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// Confirmations of until-lock rules: config.mac next to the config file, JSON
// {"until_lock": {"key veyq-ro": "<base64 HMAC>"}}. The HMAC key comes from the vault key
// (vault.Unlocked.ConfigMAC), so only someone who can unlock the vault confirms a rule.

type confirmationsFile struct {
	UntilLock map[string]string `json:"until_lock"`
}

func confirmationsPath(configFile string) string { return configFile + ".mac" }

// ConfirmationData is what the MAC of a rule covers.
func ConfirmationData(ruleID string) []byte {
	return []byte("sshvault/v1/until-lock\x00" + ruleID)
}

// LoadConfirmations reads config.mac; a missing file means no confirmations.
func LoadConfirmations(configFile string) (map[string][]byte, error) {
	raw, err := os.ReadFile(confirmationsPath(configFile))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f confirmationsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", confirmationsPath(configFile), err)
	}
	out := make(map[string][]byte, len(f.UntilLock))
	for id, s := range f.UntilLock {
		mac, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", confirmationsPath(configFile), id, err)
		}
		out[id] = mac
	}
	return out, nil
}

// WriteConfirmations replaces config.mac (mode 0600, by rename); with none it is removed.
func WriteConfirmations(configFile string, macs map[string][]byte) error {
	file := confirmationsPath(configFile)
	if len(macs) == 0 {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	f := confirmationsFile{UntilLock: map[string]string{}}
	for id, mac := range macs {
		f.UntilLock[id] = base64.StdEncoding.EncodeToString(mac)
	}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".config.mac-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}
