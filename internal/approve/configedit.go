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

type RuleJSON struct {
	Patterns []string `json:"patterns"`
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
	Hosts        []RuleJSON `json:"hosts"`
	Keys         []RuleJSON `json:"keys"`
	Apps         []RuleJSON `json:"apps"`
	Programs     []RuleJSON `json:"programs"`
}

func (c *Config) JSON() ConfigJSON {
	return ConfigJSON{
		ApproveFor: int(c.ApproveFor / time.Second), Notify: c.Notify, NotifyUnlock: c.NotifyUnlock,
		Hosts: c.rulesJSON(c.hosts), Keys: c.rulesJSON(c.keys), Apps: c.rulesJSON(c.apps), Programs: c.rulesJSON(c.programs),
	}
}

func (c *Config) rulesJSON(rs []rule) []RuleJSON {
	out := make([]RuleJSON, 0, len(rs))
	for _, r := range rs {
		j := RuleJSON{Patterns: append([]string(nil), r.patterns...)}
		switch {
		case r.hasApprove && r.approveFor == UntilLock:
			j.UntilLock = true
			_, ok := c.Confirmations[r.id()]
			j.Confirmed = &ok
		case r.hasApprove:
			s := int(r.approveFor / time.Second)
			j.ApproveFor = &s
		}
		if r.hasNotify {
			n := r.notify
			j.Notify = &n
		}
		out = append(out, j)
	}
	return out
}

// ConfigFromJSON validates like ParseConfig does for the file.
func ConfigFromJSON(j ConfigJSON) (*Config, error) {
	d, err := seconds(j.ApproveFor)
	if err != nil {
		return nil, fmt.Errorf("approve-for: %w", err)
	}
	c := &Config{ApproveFor: d, Notify: j.Notify, NotifyUnlock: j.NotifyUnlock}
	for i, rules := range [][]RuleJSON{j.Hosts, j.Keys, j.Apps, j.Programs} {
		kind := ruleKinds[i]
		for _, rj := range rules {
			if len(rj.Patterns) == 0 {
				return nil, fmt.Errorf("%s rule without pattern", kind)
			}
			r := rule{kind: kind}
			for _, p := range rj.Patterns {
				p, err := checkPattern(kind, p)
				if err != nil {
					return nil, err
				}
				r.patterns = append(r.patterns, p)
			}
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
			*c.rules(kind) = append(*c.rules(kind), r)
		}
	}
	return c, nil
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
	for _, kind := range ruleKinds {
		for _, r := range *c.rules(kind) {
			fmt.Fprintf(&b, "\n%s\n", r.id())
			if r.hasApprove {
				fmt.Fprintf(&b, "  approve-for %s\n", formatDuration(r.approveFor))
			}
			if r.hasNotify {
				fmt.Fprintf(&b, "  notify %s\n", yesNo(r.notify))
			}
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
