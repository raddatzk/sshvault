package approve

import (
	"fmt"
	"path"
	"strings"
	"time"
)

// Editing the configuration from the app (M6.2): JSON in and out, written back in canonical form.
// Durations are whole seconds.

type RuleJSON struct {
	Patterns   []string `json:"patterns"`
	ApproveFor int      `json:"approve_for"`
}

type ConfigJSON struct {
	ApproveFor   int        `json:"approve_for"`
	Notify       bool       `json:"notify"`
	NotifyUnlock bool       `json:"notify_unlock"`
	Hosts        []RuleJSON `json:"hosts"`
	Keys         []RuleJSON `json:"keys"`
}

func (c *Config) JSON() ConfigJSON {
	j := ConfigJSON{
		ApproveFor: int(c.ApproveFor / time.Second), Notify: c.Notify, NotifyUnlock: c.NotifyUnlock,
		Hosts: rulesJSON(c.hosts), Keys: rulesJSON(c.keys),
	}
	return j
}

func rulesJSON(rs []rule) []RuleJSON {
	out := make([]RuleJSON, 0, len(rs))
	for _, r := range rs {
		out = append(out, RuleJSON{Patterns: append([]string(nil), r.patterns...), ApproveFor: int(r.approveFor / time.Second)})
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
	for _, kind := range []struct {
		name  string
		rules []RuleJSON
		dst   *[]rule
	}{{"host", j.Hosts, &c.hosts}, {"key", j.Keys, &c.keys}} {
		for _, rj := range kind.rules {
			if len(rj.Patterns) == 0 {
				return nil, fmt.Errorf("%s rule without pattern", kind.name)
			}
			r := rule{set: true}
			for _, p := range rj.Patterns {
				if p == "" || strings.ContainsAny(p, " \t\r\n#") {
					return nil, fmt.Errorf("%s pattern %q: no spaces or #", kind.name, p)
				}
				if _, err := path.Match(p, ""); err != nil {
					return nil, fmt.Errorf("%s pattern %q: %w", kind.name, p, err)
				}
				if kind.name == "host" && !strings.HasPrefix(p, "SHA256:") {
					p = strings.ToLower(p)
				}
				r.patterns = append(r.patterns, p)
			}
			if r.approveFor, err = seconds(rj.ApproveFor); err != nil {
				return nil, fmt.Errorf("%s %s: %w", kind.name, strings.Join(rj.Patterns, " "), err)
			}
			*kind.dst = append(*kind.dst, r)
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
	for _, kind := range []struct {
		kw    string
		rules []rule
	}{{"host", c.hosts}, {"key", c.keys}} {
		for _, r := range kind.rules {
			fmt.Fprintf(&b, "\n%s %s\n  approve-for %s\n", kind.kw, strings.Join(r.patterns, " "), formatDuration(r.approveFor))
		}
	}
	return b.String()
}

func formatDuration(d time.Duration) string {
	switch {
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
