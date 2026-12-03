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

// Approval rules for keys, hosts, apps and programs (DESIGN.md, "Approval rules").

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

const claude = "/Applications/Claude.app/Contents/MacOS/Claude"

func TestRulesForAppsAndPrograms(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
approve-for 1m
app Claude
  approve-for 5m
app "IntelliJ IDEA" /Users/*/Apps/Tool.app
  approve-for 0
program git
  approve-for 2m
program /Users/x/bin/sync
  approve-for 10m
`))
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	cases := []struct {
		name         string
		app, program string
		want         time.Duration
	}{
		{"app by name", claude, "/usr/bin/scp", 5 * time.Minute},
		{"app and program: shorter wins", claude, "/opt/homebrew/bin/git", 2 * time.Minute},
		{"name with a space", "/Applications/IntelliJ IDEA.app/Contents/MacOS/idea", "/usr/bin/scp", 0},
		{"app by path", "/Users/x/Apps/Tool.app/Contents/MacOS/tool", "/usr/bin/scp", 0},
		{"a name does not match outside /Applications", home + "/Downloads/Claude.app/Contents/MacOS/Claude", "/usr/bin/scp", time.Minute},
		{"program by path", "/Applications/Other.app/Contents/MacOS/o", "/Users/x/bin/sync", 10 * time.Minute},
		{"a name does not match outside system folders", "/Applications/Other.app/Contents/MacOS/o", home + "/bin/git", time.Minute},
		{"nothing matches", "/Applications/Other.app/Contents/MacOS/o", "/usr/bin/scp", time.Minute},
	}
	for _, tc := range cases {
		if got := c.Decide(target("work", tc.app, tc.program), nil).ApproveFor; got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestUntilLockNeedsConfirmation(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
key veyq-ro
  approve-for until-lock
host gitlab.com
  approve-for 1m
`))
	if err != nil {
		t.Fatal(err)
	}
	tg := target("veyq-ro", claude, "/opt/homebrew/bin/git")
	dec := c.Decide(tg, nil)
	if dec.ApproveFor != MaxApproveFor || !reflect.DeepEqual(dec.Unconfirmed, []string{"key veyq-ro"}) {
		t.Fatalf("unconfirmed: %+v", dec)
	}
	var asked []string
	confirmed := func(id string, mac []byte) bool {
		asked = append(asked, id+"="+string(mac))
		return string(mac) == "ok"
	}
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != MaxApproveFor {
		t.Fatalf("without a stored confirmation: %+v", dec)
	}
	c.Confirmations = map[string][]byte{"key veyq-ro": []byte("ok")}
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != UntilLock || dec.Unconfirmed != nil {
		t.Fatalf("confirmed: %+v (asked %v)", dec, asked)
	}
	c.Confirmations["key veyq-ro"] = []byte("forged")
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != MaxApproveFor {
		t.Fatalf("wrong MAC: %+v", dec)
	}
	// until-lock is the longest value: a shorter rule that matches as well wins.
	c.Confirmations["key veyq-ro"] = []byte("ok")
	tg.HostNames = []string{"gitlab.com"}
	if dec := c.Decide(tg, confirmed); dec.ApproveFor != time.Minute {
		t.Fatalf("with a shorter host rule: %+v", dec)
	}
}

func TestNotifyPerRule(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
notify yes
key veyq-ro
  notify no
key github
  approve-for 5m
app Claude
  notify no
host github.com
  notify yes
`))
	if err != nil {
		t.Fatal(err)
	}
	quietTarget := target("veyq-ro", "/Applications/Other.app/Contents/MacOS/o", "/opt/homebrew/bin/git")
	quietTarget.HostNames = []string{"gitlab.com"}
	if c.Decide(quietTarget, nil).Notify {
		t.Error("key rule notify no")
	}
	if !c.Decide(target("veyq-ro", claude, "/opt/homebrew/bin/git"), nil).Notify {
		t.Error("notify yes from the host rule wins over no")
	}
	other := target("github", "/Applications/Other.app/Contents/MacOS/o", "/opt/homebrew/bin/git")
	other.HostNames = []string{"gitlab.com"}
	if dec := c.Decide(other, nil); !dec.Notify || dec.ApproveFor != 5*time.Minute {
		t.Errorf("a rule without notify keeps the default: %+v", dec)
	}
	c.Notify = false
	if c.Decide(target("x", claude, "/usr/bin/scp"), nil).Notify != true {
		t.Error("host rule notify yes over the default no")
	}
}

func TestRuleSyntax(t *testing.T) {
	text := `approve-for 2m
notify no
notify-unlock yes

host github.com
  approve-for 5m

key veyq-ro
  approve-for until-lock
  notify no

app "IntelliJ IDEA" Claude
  notify yes

program git
  approve-for 0
`
	c, err := ParseConfig(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseConfig(strings.NewReader(c.Format()))
	if err != nil {
		t.Fatalf("%v in\n%s", err, c.Format())
	}
	if !reflect.DeepEqual(c.JSON(), again.JSON()) {
		t.Fatalf("Format/Parse changed the rules:\n%s", c.Format())
	}
	for _, want := range []string{"key veyq-ro\n  approve-for until-lock\n  notify no\n", "app \"IntelliJ IDEA\" Claude\n  notify yes\n", "program git\n  approve-for 0\n"} {
		if !strings.Contains(c.Format(), want) {
			t.Errorf("format lacks %q:\n%s", want, c.Format())
		}
	}
	if got := c.UntilLockRules(); !reflect.DeepEqual(got, []string{"key veyq-ro"}) {
		t.Errorf("UntilLockRules: %v", got)
	}

	for name, bad := range map[string]string{
		"until-lock globally":       "approve-for until-lock",
		"notify-unlock in a rule":   "key a\n notify-unlock no",
		"rule without settings":     "app Claude",
		"unterminated quote":        "app \"IntelliJ IDEA\n approve-for 0",
		"space in a host pattern":   "host \"a b\"\n approve-for 0",
		"notify needs yes or no":    "key a\n notify maybe",
		"program without a pattern": "program\n approve-for 0",
	} {
		if _, err := ParseConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRulesJSON(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
key veyq-ro
  approve-for until-lock
  notify no
app "IntelliJ IDEA"
  approve-for 5m
program git
  notify yes
`))
	if err != nil {
		t.Fatal(err)
	}
	c.Confirmations = map[string][]byte{"key veyq-ro": []byte("mac")}
	raw, _ := json.Marshal(c.JSON())
	for _, want := range []string{
		`"keys":[{"patterns":["veyq-ro"],"until_lock":true,"notify":false,"confirmed":true}]`,
		`"apps":[{"patterns":["IntelliJ IDEA"],"approve_for":300}]`,
		`"programs":[{"patterns":["git"],"notify":true}]`,
		`"hosts":[]`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("JSON lacks %s:\n%s", want, raw)
		}
	}
	// The app sends "confirmed" back; it is ignored as input.
	var j ConfigJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	back, err := ConfigFromJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	if back.Format() != c.Format() {
		t.Fatalf("round trip:\n%s\nwant\n%s", back.Format(), c.Format())
	}

	five, yes := 300, true
	for name, r := range map[string]RuleJSON{
		"until-lock and a duration": {Patterns: []string{"a"}, ApproveFor: &five, UntilLock: true},
		"neither":                   {Patterns: []string{"a"}},
		"newline in a pattern":      {Patterns: []string{"a\nb"}, Notify: &yes},
		"quote in a pattern":        {Patterns: []string{`a"b`}, Notify: &yes},
	} {
		if _, err := ConfigFromJSON(ConfigJSON{ApproveFor: 60, Apps: []RuleJSON{r}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConfirmationsFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config")
	if m, err := LoadConfirmations(file); err != nil || len(m) != 0 {
		t.Fatalf("missing file: %v %v", m, err)
	}
	want := map[string][]byte{"key veyq-ro": {1, 2, 3}, `app "IntelliJ IDEA"`: {4}}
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
	if string(ConfirmationData("key a")) == string(ConfirmationData("key b")) {
		t.Fatal("confirmation data must depend on the rule")
	}
}

// The approver: an until-lock approval outlasts the 15 minutes but not a lock, only once
// confirmed, and only for the verified key name.
func TestUntilLockApprovals(t *testing.T) {
	f := newFixture(t, "key veyq-ro\n  approve-for until-lock\n")
	f.a.Config.Confirmations = map[string][]byte{"key veyq-ro": []byte("mac")}
	unlocked := true
	f.a.ConfigMAC = func(data []byte) ([]byte, bool) {
		if string(data) != string(ConfirmationData("key veyq-ro")) {
			return []byte("other"), unlocked
		}
		return []byte("mac"), unlocked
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
	f.a.Config.Confirmations = map[string][]byte{"key veyq-ro": []byte("forged")}
	f.a.Approve(f.req("veyq-ro"))
	f.clock.advance(16 * time.Minute)
	f.a.Approve(f.req("veyq-ro"))
	if f.prompt.count() != 4 {
		t.Fatalf("unconfirmed: %d dialogs, want a new one after 15 minutes", f.prompt.count())
	}

	// The name before unlocking comes from unauthenticated data: the rule applies to the
	// verified name, never to the one in the request.
	f.a.Clear()
	f.a.Config.Confirmations = map[string][]byte{"key veyq-ro": []byte("mac")}
	f.a.VerifiedName = func(fp string) (string, bool) { return "github", true }
	f.a.Approve(f.req("veyq-ro"))
	f.clock.advance(2 * time.Minute)
	f.a.Approve(f.req("veyq-ro"))
	if f.prompt.count() != 6 {
		t.Fatalf("renamed in iCloud: %d dialogs, want the default of 1 minute", f.prompt.count())
	}
}

func TestAuditNotifyPerRule(t *testing.T) {
	f := newFixture(t, "key veyq-ro\n  notify no\n")
	var notes int
	au := &Audit{Approver: f.a, File: filepath.Join(t.TempDir(), "sign.log"), Notify: func(string, string) { notes++ }, Log: quiet}
	au.Record(agent.Event{Request: f.req("veyq-ro"), Alg: "ssh-ed25519"})
	au.Record(agent.Event{Request: f.req("github"), Alg: "ssh-ed25519"})
	if notes != 1 {
		t.Fatalf("%d notifications, want only the one for github", notes)
	}
}
