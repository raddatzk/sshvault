package approve

import (
	"strings"
	"testing"
	"time"
)

func TestActiveApprovals(t *testing.T) {
	f := newFixture(t, "approve-for 2m\nmatch key ro\n  approve-for 10m\nmatch key loud\n  notify yes\n")
	for _, k := range []string{"ro", "loud", "plain"} {
		if err := f.a.Approve(f.req(k)); err != nil {
			t.Fatal(err)
		}
	}
	got := f.a.Active()
	if len(got) != 3 || f.a.Approvals() != 3 {
		t.Fatalf("active: %+v", got)
	}
	// Soonest to end first, then by key.
	for i, want := range []struct {
		key   string
		until time.Duration
		rule  string
	}{{"loud", 2 * time.Minute, ""}, {"plain", 2 * time.Minute, ""}, {"ro", 10 * time.Minute, "match key ro"}} {
		a := got[i]
		if a.Allow != (Criteria{Key: want.key, Host: "github.com", App: "iTerm", Program: "git"}) || a.User != "git" {
			t.Errorf("%d: %+v", i, a)
		}
		if a.UntilLock || a.Until != f.clock.t.Add(want.until).Format(time.RFC3339) {
			t.Errorf("%s until %q", want.key, a.Until)
		}
		if want.rule == "" && len(a.Rules) != 0 || want.rule != "" && (len(a.Rules) != 1 || a.Rules[0].ID() != want.rule) {
			t.Errorf("%s rules: %+v", want.key, a.Rules)
		}
	}

	f.clock.advance(5 * time.Minute)
	if got = f.a.Active(); len(got) != 1 || got[0].Allow.Key != "ro" {
		t.Fatalf("expired ones: %+v", got)
	}
	f.a.Clear()
	if got = f.a.Active(); got == nil || len(got) != 0 {
		t.Fatalf("after a lock: %#v (want an empty list, not null)", got)
	}
}

func TestActiveUntilLock(t *testing.T) {
	f := newFixture(t, "")
	f.a.mu.Lock()
	f.a.cache = map[string]approval{"x": {until: untilLock, allow: Criteria{Key: "ro"}}}
	f.a.mu.Unlock()
	if got := f.a.Active(); len(got) != 1 || !got[0].UntilLock || got[0].Until != "" {
		t.Fatalf("until-lock: %+v", got)
	}
}

// Changing the rules applies to approvals that are already remembered, but only to end them sooner.
func TestSetConfigEndsApprovals(t *testing.T) {
	const ro, other = "match key ro\n  approve-for 10m\n", "match key other\n  approve-for 10m\n"
	for name, c := range map[string]struct {
		config string
		want   map[string]time.Duration // time left, 1 minute after the approval
	}{
		"unchanged":         {ro + other, map[string]time.Duration{"ro": 9 * time.Minute, "other": 9 * time.Minute, "plain": time.Minute}},
		"rule removed":      {other, map[string]time.Duration{"other": 9 * time.Minute, "plain": time.Minute}},
		"rule shortened":    {"match key ro\n  approve-for 3m\n" + other, map[string]time.Duration{"ro": 2 * time.Minute, "other": 9 * time.Minute, "plain": time.Minute}},
		"rule lengthened":   {"match key ro\n  approve-for 15m\n" + other, map[string]time.Duration{"ro": 9 * time.Minute, "other": 9 * time.Minute, "plain": time.Minute}},
		"always ask":        {"match key ro\n  approve-for 0\n" + other, map[string]time.Duration{"other": 9 * time.Minute, "plain": time.Minute}},
		"rule added":        {ro + other + "match key plain\n  approve-for 10m\n", map[string]time.Duration{"ro": 9 * time.Minute, "other": 9 * time.Minute, "plain": time.Minute}},
		"only notify, gone": {"match key ro\n  notify no\n" + other, map[string]time.Duration{"other": 9 * time.Minute, "plain": time.Minute}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "approve-for 2m\n"+ro+other)
			f.a.AfterFunc = func(time.Duration, func()) {}
			for _, k := range []string{"ro", "other", "plain"} {
				if err := f.a.Approve(f.req(k)); err != nil {
					t.Fatal(err)
				}
			}
			f.clock.advance(time.Minute)
			cfg, err := ParseConfig(strings.NewReader("approve-for 2m\n" + c.config))
			if err != nil {
				t.Fatal(err)
			}
			f.a.SetConfig(cfg)
			got := f.a.Active()
			if len(got) != len(c.want) {
				t.Fatalf("active: %+v", got)
			}
			for _, a := range got {
				if want := f.clock.t.Add(c.want[a.Allow.Key]).Format(time.RFC3339); a.Until != want {
					t.Errorf("%s until %s, want %s", a.Allow.Key, a.Until, want)
				}
			}
		})
	}
}

func TestSetConfigEndsUntilLock(t *testing.T) {
	f := newFixture(t, "match key ro\n  approve-for until-lock\n")
	f.a.ConfigMAC = func(data []byte) ([]byte, bool) { return append([]byte("mac "), data...), true }
	confirm := func(c *Config) {
		c.Confirmations = map[string][]byte{"match key ro": append([]byte("mac "), ConfirmationData("match key ro")...)}
	}
	confirm(f.a.Config)
	if err := f.a.Approve(f.req("ro")); err != nil {
		t.Fatal(err)
	}
	same, _ := ParseConfig(strings.NewReader("match key ro\n  approve-for until-lock\n"))
	confirm(same)
	f.a.SetConfig(same)
	if got := f.a.Active(); len(got) != 1 || !got[0].UntilLock {
		t.Fatalf("an unrelated reload must keep it: %+v", got)
	}
	f.a.SetConfig(DefaultConfig())
	if f.a.Approvals() != 0 {
		t.Fatal("rule removed, approval still active")
	}
	f.a.Approve(f.req("ro"))
	if f.prompt.count() != 2 {
		t.Fatalf("%d dialogs, want a new one after the rule is gone", f.prompt.count())
	}
}

// Rules changed while the dialog is open: the approval counts once and is not remembered.
func TestConfigChangedDuringDialog(t *testing.T) {
	f := newFixture(t, "match key ro\n  approve-for 10m\n")
	f.a.VerifiedName = func(string) (string, bool) { // called by decide, after it took the config
		f.a.SetConfig(DefaultConfig())
		return "ro", true
	}
	if err := f.a.Approve(f.req("ro")); err != nil {
		t.Fatal(err)
	}
	if n := f.a.Approvals(); n != 0 {
		t.Fatalf("%d approvals remembered from the old rules", n)
	}
}

func confirmedConfig(t *testing.T, text string) *Config {
	t.Helper()
	c, err := ParseConfig(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	c.Confirmations = map[string][]byte{}
	for _, id := range c.UntilLockRules() {
		c.Confirmations[id] = append([]byte("mac "), ConfirmationData(id)...)
	}
	return c
}

// "Until the screen locks" chosen right after a login counts for that login, also when the
// default is to always ask, so that nothing was remembered.
func TestUntilLockRuleActivatesRecentApproval(t *testing.T) {
	const rule = "approve-for 0\nmatch key ro\n  approve-for until-lock\n"
	for name, c := range map[string]struct {
		prepare func(f *fixture)
		config  func() *Config
		want    int
	}{
		"confirmed":             {nil, func() *Config { return confirmedConfig(t, rule) }, 1},
		"not confirmed":         {nil, func() *Config { c := confirmedConfig(t, rule); c.Confirmations = nil; return c }, 0},
		"other key":             {nil, func() *Config { return confirmedConfig(t, strings.ReplaceAll(rule, "ro\n", "x\n")) }, 0},
		"only 15 minutes":       {nil, func() *Config { return confirmedConfig(t, "approve-for 0\nmatch key ro\n  approve-for 15m\n") }, 0},
		"screen locked since":   {func(f *fixture) { f.a.Clear() }, func() *Config { return confirmedConfig(t, rule) }, 0},
		"safe mode":             {func(f *fixture) { f.a.SetDegraded(true) }, func() *Config { return confirmedConfig(t, rule) }, 0},
		"approved too long ago": {func(f *fixture) { f.clock.advance(recentApproval) }, func() *Config { return confirmedConfig(t, rule) }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "approve-for 0")
			f.a.ConfigMAC = func(data []byte) ([]byte, bool) { return append([]byte("mac "), data...), true }
			if err := f.a.Approve(f.req("ro")); err != nil {
				t.Fatal(err)
			}
			if f.a.Approvals() != 0 {
				t.Fatal("approve-for 0 remembers nothing")
			}
			if c.prepare != nil {
				c.prepare(f)
			}
			f.a.SetConfig(c.config())
			if got := f.a.Active(); len(got) != c.want || c.want == 1 && !got[0].UntilLock {
				t.Fatalf("active: %+v, want %d", got, c.want)
			}
			f.a.Approve(f.req("ro"))
			if n := f.prompt.count(); n != 2-c.want {
				t.Fatalf("%d dialogs, want %d", n, 2-c.want)
			}
		})
	}
}

// The 15 minute button needs no Touch ID, so only the click itself (Extend) lengthens an
// approval; a changed config file alone does not.
func TestExtend(t *testing.T) {
	f := newFixture(t, "approve-for 0")
	f.a.AfterFunc = func(time.Duration, func()) {}
	f.a.Approve(f.req("ro"))
	f.a.Approve(f.req("other"))
	granted := f.clock.t
	f.clock.advance(20 * time.Second)
	ro := Criteria{Key: "ro", Host: "github.com", App: "iTerm", Program: "git"}
	f.a.Extend(ro)
	if f.a.Approvals() != 0 {
		t.Fatal("no rule for it: nothing to extend")
	}
	cfg := confirmedConfig(t, "approve-for 0\nmatch key ro host github.com app iTerm program git\n  approve-for 15m\n")
	f.a.SetConfig(cfg)
	if f.a.Approvals() != 0 {
		t.Fatal("the config alone must not lengthen an approval")
	}
	f.a.Extend(ro)
	got := f.a.Active()
	if len(got) != 1 || got[0].Allow != ro || got[0].Until != granted.Add(15*time.Minute).Format(time.RFC3339) || len(got[0].Rules) != 1 {
		t.Fatalf("active: %+v", got)
	}
}
