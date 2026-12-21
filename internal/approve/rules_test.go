package approve

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"sshvault/internal/agent"
)

// Approval rules (DESIGN.md, "Approval rules"): a tool approved for a key and host, made from
// an entry of the activity.

func target(key, app, program string) Target {
	return Target{
		HostNames: []string{"github.com"}, HostFP: "SHA256:gh", Key: key,
		Process: Describe([]Proc{
			{Name: "ssh", Path: "/usr/bin/ssh"},
			{Name: filepath.Base(program), Path: program},
			{Name: "Claude", Path: app},
		}),
	}
}

const (
	claude = "/Applications/Claude.app/Contents/MacOS/Claude"
	git    = "/opt/homebrew/bin/git"
	other  = "/Applications/Other.app/Contents/MacOS/o"
)

func TestMatchRules(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
approve-for 1m
match key veyq-ro host github.com app Claude program git
  approve-for 10m
match app "IntelliJ IDEA" program git
  approve-for 5m
match program /Users/x/bin/sync
  approve-for 0
`))
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	intellij := "/Applications/IntelliJ IDEA.app/Contents/MacOS/idea"
	cases := []struct {
		name              string
		key, app, program string
		host              string
		want              time.Duration
	}{
		{"all criteria", "veyq-ro", claude, git, "github.com", 10 * time.Minute},
		{"another key", "github", claude, git, "github.com", time.Minute},
		{"another host", "veyq-ro", claude, git, "gitlab.com", time.Minute},
		{"another app", "veyq-ro", other, git, "github.com", time.Minute},
		{"another program", "veyq-ro", claude, "/usr/bin/scp", "github.com", time.Minute},
		{"a Claude.app outside /Applications", "veyq-ro", home + "/Downloads/Claude.app/Contents/MacOS/Claude", git, "github.com", time.Minute},
		{"a git outside system folders", "veyq-ro", claude, home + "/bin/git", "github.com", time.Minute},
		{"app name with a space, any key", "prod", intellij, git, "github.com", 5 * time.Minute},
		{"program by path", "prod", other, "/Users/x/bin/sync", "github.com", 0},
	}
	for _, tc := range cases {
		tg := target(tc.key, tc.app, tc.program)
		tg.HostNames = []string{tc.host}
		if got := c.Decide(tg, nil).ApproveFor; got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestOverlappingRulesTakeTheStricterValue(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
notify yes
match key veyq-ro app Claude
  approve-for 10m
  notify no
match host github.com
  approve-for 2m
match key veyq-ro
  notify yes
`))
	if err != nil {
		t.Fatal(err)
	}
	dec := c.Decide(target("veyq-ro", claude, git), nil)
	if dec.ApproveFor != 2*time.Minute || !dec.Notify {
		t.Fatalf("%+v: want the shorter duration and notify yes", dec)
	}
	tg := target("veyq-ro", claude, git)
	tg.HostNames = []string{"gitlab.com"}
	c.rules = c.rules[:1]
	if dec := c.Decide(tg, nil); dec.ApproveFor != 10*time.Minute || dec.Notify {
		t.Fatalf("one rule: %+v", dec)
	}
}

func TestLegacyHostAndKeyRules(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
host github.com *.example.com
  approve-for 5m
key prod
  approve-for 0
  notify no
`))
	if err != nil {
		t.Fatal(err)
	}
	f := c.Format()
	for _, want := range []string{"match host github.com\n  approve-for 5m\n", "match host *.example.com\n  approve-for 5m\n", "match key prod\n  approve-for 0\n  notify no\n"} {
		if !strings.Contains(f, want) {
			t.Errorf("format lacks %q:\n%s", want, f)
		}
	}
	if strings.Contains(f, "\nhost ") || strings.Contains(f, "\nkey ") {
		t.Errorf("old syntax written back:\n%s", f)
	}
}

func TestUntilLockNeedsConfirmation(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
match key veyq-ro app Claude
  approve-for until-lock
match host gitlab.com
  approve-for 1m
`))
	if err != nil {
		t.Fatal(err)
	}
	const id = "match key veyq-ro app Claude"
	tg := target("veyq-ro", claude, git)
	dec := c.Decide(tg, nil)
	if dec.ApproveFor != MaxApproveFor || !reflect.DeepEqual(dec.Unconfirmed, []string{id}) {
		t.Fatalf("unconfirmed: %+v", dec)
	}
	confirmed := func(got string, mac []byte) bool { return got == id && string(mac) == "ok" }
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != MaxApproveFor {
		t.Fatalf("without a stored confirmation: %+v", dec)
	}
	c.Confirmations = map[string][]byte{id: []byte("ok")}
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != UntilLock || dec.Unconfirmed != nil {
		t.Fatalf("confirmed: %+v", dec)
	}
	c.Confirmations[id] = []byte("forged")
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != MaxApproveFor {
		t.Fatalf("wrong MAC: %+v", dec)
	}
	c.Confirmations[id] = []byte("ok")
	tg.HostNames = []string{"gitlab.com"}
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != time.Minute {
		t.Fatalf("with a shorter rule that matches as well: %+v", dec)
	}
	if got := c.UntilLockRules(); !reflect.DeepEqual(got, []string{id}) {
		t.Errorf("UntilLockRules: %v", got)
	}
}

func TestRuleSyntax(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`approve-for 2m
notify no

match program git app "IntelliJ IDEA" key veyq-ro host SHA256:abc
  approve-for until-lock
  notify no
`))
	if err != nil {
		t.Fatal(err)
	}
	want := "\nmatch key veyq-ro host SHA256:abc app \"IntelliJ IDEA\" program git\n  approve-for until-lock\n  notify no\n"
	if !strings.Contains(c.Format(), want) {
		t.Fatalf("format (fixed order of criteria):\n%s", c.Format())
	}
	again, err := ParseConfig(strings.NewReader(c.Format()))
	if err != nil || !reflect.DeepEqual(c.JSON(), again.JSON()) {
		t.Fatalf("Format/Parse: %v\n%s", err, c.Format())
	}

	for name, bad := range map[string]string{
		"until-lock globally":     "approve-for until-lock",
		"notify-unlock in a rule": "match key a\n notify-unlock no",
		"rule without settings":   "match app Claude",
		"match without criteria":  "match\n approve-for 0",
		"odd number of words":     "match key\n approve-for 0",
		"unknown criterion":       "match user git\n approve-for 0",
		"criterion twice":         "match key a key b\n approve-for 0",
		"unterminated quote":      "match app \"IntelliJ IDEA\n approve-for 0",
		"space in a host":         "match host \"a b\"\n approve-for 0",
		"app and program kinds":   "app Claude\n approve-for 0",
	} {
		if _, err := ParseConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRulesJSON(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
match key veyq-ro app Claude
  approve-for until-lock
  notify no
match app "IntelliJ IDEA"
  approve-for 5m
`))
	if err != nil {
		t.Fatal(err)
	}
	c.Confirmations = map[string][]byte{"match key veyq-ro app Claude": []byte("mac")}
	raw, _ := json.Marshal(c.JSON())
	want := `"rules":[{"key":"veyq-ro","app":"Claude","until_lock":true,"notify":false,"confirmed":true},{"app":"IntelliJ IDEA","approve_for":300}]`
	if !strings.Contains(string(raw), want) {
		t.Fatalf("JSON:\n%s\nwant %s", raw, want)
	}
	var j ConfigJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	back, err := ConfigFromJSON(j) // "confirmed" comes back from the app and is ignored
	if err != nil || back.Format() != c.Format() {
		t.Fatalf("round trip: %v\n%s", err, back.Format())
	}
	five := 300
	for name, r := range map[string]RuleJSON{
		"until-lock and a duration": {Criteria: Criteria{Key: "a"}, ApproveFor: &five, UntilLock: true},
		"no setting":                {Criteria: Criteria{Key: "a"}},
		"no criteria":               {ApproveFor: &five},
		"quote in an app":           {Criteria: Criteria{App: `a"b`}, ApproveFor: &five},
	} {
		if _, err := ConfigFromJSON(ConfigJSON{ApproveFor: 60, Rules: []RuleJSON{r}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A log entry proposes the rule for exactly its key, host, app and program.
func TestAllowFor(t *testing.T) {
	home, _ := os.UserHomeDir()
	cases := []struct {
		name string
		line LogLine
		want *Criteria
	}{
		{"names where the dialog shows names",
			LogLine{Result: "signed", Key: "veyq-ro", Host: "github.com", ProgramPath: git, AppPath: "/Applications/Claude.app"},
			&Criteria{Key: "veyq-ro", Host: "github.com", App: "Claude", Program: "git"}},
		{"paths elsewhere",
			LogLine{Result: "denied", Key: "veyq-ro", HostFP: "SHA256:abc", ProgramPath: home + "/bin/sync", AppPath: home + "/Library/Claude/claude.app"},
			&Criteria{Key: "veyq-ro", Host: "SHA256:abc", App: home + "/Library/Claude/claude.app", Program: home + "/bin/sync"}},
		{"entries from before the paths",
			LogLine{Result: "signed", Key: "veyq-ro", Host: "github.com", Program: "~/bin/sync", App: "Claude"},
			&Criteria{Key: "veyq-ro", Host: "github.com", App: "Claude", Program: home + "/bin/sync"}},
		{"without an app", LogLine{Result: "signed", Key: "k", Program: "launchd-helper", ProgramPath: "/usr/local/bin/launchd-helper"},
			&Criteria{Key: "k", Program: "launchd-helper"}},
		{"not a signature", LogLine{Result: "exported", Key: "k", Program: "zsh"}, nil},
		{"no key", LogLine{Result: "signed", Program: "git"}, nil},
	}
	for _, tc := range cases {
		if got := AllowFor(tc.line); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}

	// The proposed rule matches the request it came from, and only that tool.
	f := newFixture(t, "")
	logFile := filepath.Join(t.TempDir(), "sign.log")
	var published LogLine
	au := &Audit{Approver: f.a, File: logFile, Publish: func(l LogLine) { published = l }, Log: quiet}
	au.Record(agent.Event{Request: f.req("veyq-ro"), Alg: "ssh-ed25519"})
	lines, err := ReadLog(logFile, 0)
	if err != nil || len(lines) != 1 || lines[0].Allow == nil || !reflect.DeepEqual(published.Allow, lines[0].Allow) {
		t.Fatalf("log: %+v, published %+v, %v", lines, published, err)
	}
	if raw, _ := os.ReadFile(logFile); strings.Contains(string(raw), `"allow"`) {
		t.Fatal(`"allow" must not be stored`)
	}
	cr := *lines[0].Allow
	if cr != (Criteria{Key: "veyq-ro", Host: "github.com", App: "iTerm", Program: "git"}) {
		t.Fatalf("criteria: %+v", cr)
	}
	cfg := &Config{ApproveFor: time.Minute, rules: []rule{{Criteria: cr, approveFor: 10 * time.Minute, hasApprove: true}}}
	d := f.a.Describe(f.req("veyq-ro"))
	tg := Target{HostNames: d.HostNames, HostFP: d.HostFP, Key: "veyq-ro", Process: d.Process}
	if got := cfg.Decide(tg, nil).ApproveFor; got != 10*time.Minute {
		t.Fatalf("the rule does not match its own request: %v", got)
	}
	tg.Key = "github"
	if got := cfg.Decide(tg, nil).ApproveFor; got != time.Minute {
		t.Fatalf("the rule matches another key: %v", got)
	}
}

func TestConfirmationsFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config")
	if m, err := LoadConfirmations(file); err != nil || len(m) != 0 {
		t.Fatalf("missing file: %v %v", m, err)
	}
	want := map[string][]byte{"match key veyq-ro": {1, 2, 3}, `match app "IntelliJ IDEA"`: {4}}
	if err := WriteConfirmations(file, want); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(file + ".mac"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config.mac: %v %v", fi, err)
	}
	got, err := LoadConfirmations(file)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: %v %v", got, err)
	}
	c, err := LoadConfig(file) // config missing, confirmations present
	if err != nil || !reflect.DeepEqual(c.Confirmations, want) {
		t.Fatalf("LoadConfig: %+v %v", c, err)
	}
	if err := WriteConfirmations(file, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file + ".mac"); !os.IsNotExist(err) {
		t.Fatal("config.mac stays without confirmations")
	}
	if string(ConfirmationData("match key a")) == string(ConfirmationData("match key b")) {
		t.Fatal("confirmation data must depend on the rule")
	}
}

// The approver: an until-lock approval outlasts the 15 minutes but not a lock, only once
// confirmed, and only for the verified key name.
func TestUntilLockApprovals(t *testing.T) {
	const id = "match key veyq-ro"
	f := newFixture(t, "match key veyq-ro\n  approve-for until-lock\n")
	f.a.Config.Confirmations = map[string][]byte{id: []byte("mac")}
	f.a.ConfigMAC = func(data []byte) ([]byte, bool) {
		if string(data) != string(ConfirmationData(id)) {
			return []byte("other"), true
		}
		return []byte("mac"), true
	}

	if err := f.a.Approve(f.req("veyq-ro")); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(10 * time.Hour)
	if err := f.a.Approve(f.req("veyq-ro")); err != nil || f.prompt.count() != 1 {
		t.Fatalf("after 10 hours: %d dialogs, %v", f.prompt.count(), err)
	}
	f.a.Clear() // screen lock
	f.a.Approve(f.req("veyq-ro"))
	if f.prompt.count() != 2 {
		t.Fatalf("a lock must end it: %d dialogs", f.prompt.count())
	}

	// Without a valid confirmation it counts as 15 minutes.
	f.a.Clear()
	f.a.Config.Confirmations = map[string][]byte{id: []byte("forged")}
	f.a.Approve(f.req("veyq-ro"))
	f.clock.advance(16 * time.Minute)
	f.a.Approve(f.req("veyq-ro"))
	if f.prompt.count() != 4 {
		t.Fatalf("unconfirmed: %d dialogs, want a new one after 15 minutes", f.prompt.count())
	}

	// The name before unlocking comes from unauthenticated data: the rule applies to the
	// verified name, never to the one in the request.
	f.a.Clear()
	f.a.Config.Confirmations = map[string][]byte{id: []byte("mac")}
	f.a.VerifiedName = func(fp string) (string, bool) { return "github", true }
	f.a.Approve(f.req("veyq-ro"))
	f.clock.advance(2 * time.Minute)
	f.a.Approve(f.req("veyq-ro"))
	if f.prompt.count() != 6 {
		t.Fatalf("renamed in iCloud: %d dialogs, want the default of 1 minute", f.prompt.count())
	}
}

func TestAuditNotifyPerRule(t *testing.T) {
	f := newFixture(t, "match key veyq-ro\n  notify no\n")
	var notes int
	au := &Audit{Approver: f.a, File: filepath.Join(t.TempDir(), "sign.log"), Notify: func(string, string) { notes++ }, Log: quiet}
	au.Record(agent.Event{Request: f.req("veyq-ro"), Alg: "ssh-ed25519"})
	au.Record(agent.Event{Request: f.req("github"), Alg: "ssh-ed25519"})
	if notes != 1 {
		t.Fatalf("%d notifications, want only the one for github", notes)
	}
}

func TestRuleInWords(t *testing.T) {
	home, _ := os.UserHomeDir()
	for _, c := range []struct {
		cr              Criteria
		lang            string
		note            bool
		tool, key, host string
	}{
		{Criteria{Key: "veyq", Host: "github.com", App: "Claude", Program: "git"}, "en", false, "git (Claude)", "the key “veyq”", "github.com"},
		{Criteria{Key: "veyq", Host: "github.com", App: "Claude", Program: "git"}, "de", false, "git (Claude)", "den Schlüssel „veyq“", "github.com"},
		{Criteria{Program: home + "/bin/fetch"}, "en", false, "~/bin/fetch", "any key", "any host"},
		{Criteria{Host: "github.com"}, "de", false, "jedem Programm", "jeden Schlüssel", "github.com"},
		{Criteria{Host: "github.com"}, "de", true, "Jedes Programm", "jeden Schlüssel", "github.com"},
	} {
		tool, key, host := c.cr.Words(c.lang, c.note)
		if tool != c.tool || key != c.key || host != c.host {
			t.Errorf("%+v %s: %q %q %q", c.cr, c.lang, tool, key, host)
		}
	}
}

// Renaming a key renames the key criterion of the rules that name it, and nothing else.
func TestRenameKey(t *testing.T) {
	parse := func(s string) *Config {
		t.Helper()
		c, err := ParseConfig(strings.NewReader(s))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const file = `
approve-for 1m
match key veyq-ro host github.com app Claude program git
  approve-for until-lock
  notify no
match key veyq-ro
  approve-for 5m
match key veyq-* host github.com
  approve-for 2m
match key other app Claude
  notify no
`
	c := parse(file)
	renamed, err := c.RenameKey("veyq-ro", "veyq-deploy")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"match key veyq-ro host github.com app Claude program git": "match key veyq-deploy host github.com app Claude program git",
		"match key veyq-ro": "match key veyq-deploy",
	}
	if !reflect.DeepEqual(renamed, want) {
		t.Fatalf("renamed: %v", renamed)
	}
	if got := c.UntilLockRules(); !reflect.DeepEqual(got, []string{"match key veyq-deploy host github.com app Claude program git"}) {
		t.Fatalf("until-lock: %v", got)
	}
	// Settings and order stay; patterns and other keys are left alone.
	if !strings.Contains(c.Format(), "match key veyq-deploy host github.com app Claude program git\n  approve-for until-lock\n  notify no\n\nmatch key veyq-deploy\n  approve-for 5m\n\nmatch key veyq-* host github.com") {
		t.Fatalf("format:\n%s", c.Format())
	}

	// No rule names the key: nothing changes, any name is fine.
	c = parse(file)
	if renamed, err := c.RenameKey("github", "my key*"); err != nil || len(renamed) != 0 {
		t.Fatalf("no rules: %v %v", renamed, err)
	}
	if c.Format() != parse(file).Format() {
		t.Error("config changed without a matching rule")
	}

	// A name that cannot stand in a rule literally (space, glob) would change its meaning.
	for _, bad := range []string{"veyq deploy", "veyq-*", "veyq?", "veyq[1]", `a\b`, `a"b`, "a#b"} {
		c = parse(file)
		if _, err := c.RenameKey("veyq-ro", bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
		if c.Format() != parse(file).Format() {
			t.Errorf("%q: config changed despite the error", bad)
		}
	}

	// A rule left over for the new name (a removed key) would apply to the renamed key.
	c = parse(file)
	if _, err := c.RenameKey("veyq-ro", "other"); err == nil || !strings.Contains(err.Error(), "match key other app Claude") {
		t.Errorf("left-over rule: %v", err)
	}
	c = parse(file)
	if _, err := c.RenameKey("github", "other"); err == nil {
		t.Error("left-over rule without rules for the old name: no error")
	}
}
