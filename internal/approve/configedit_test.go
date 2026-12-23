package approve

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

const sampleConfig = `# my settings
approve-for 2m
notify no
notify-unlock yes

host github.com *.GitHub.com
  approve-for 5m

key prod staging-*
  approve-for 0
`

func TestConfigJSONRoundTrip(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(sampleConfig))
	if err != nil {
		t.Fatal(err)
	}
	j := c.JSON()
	want := ConfigJSON{
		ApproveFor: 120, Notify: false, NotifyUnlock: true,
		// Rules from before match rules: one per pattern.
		Rules: []RuleJSON{
			{Criteria: Criteria{Host: "github.com"}, ApproveFor: ip(300)},
			{Criteria: Criteria{Host: "*.github.com"}, ApproveFor: ip(300)},
			{Criteria: Criteria{Key: "prod"}, ApproveFor: ip(0)},
			{Criteria: Criteria{Key: "staging-*"}, ApproveFor: ip(0)},
		},
	}
	if !reflect.DeepEqual(j, want) {
		t.Fatalf("JSON:\n%+v\nwant\n%+v", j, want)
	}
	raw, _ := json.Marshal(j)
	if s := string(raw); !strings.Contains(s, `"approve_for":120`) || !strings.Contains(s, `"notify_unlock":true`) {
		t.Fatalf("field names: %s", s)
	}

	back, err := ConfigFromJSON(j)
	if err != nil {
		t.Fatal(err)
	}
	// The written form parses to the same configuration.
	again, err := ParseConfig(strings.NewReader(back.Format()))
	if err != nil {
		t.Fatalf("%v in:\n%s", err, back.Format())
	}
	if !reflect.DeepEqual(again.JSON(), want) {
		t.Fatalf("after Format/Parse:\n%+v", again.JSON())
	}
	if f := back.Format(); !strings.Contains(f, "approve-for 2m\n") || !strings.Contains(f, "match host *.github.com\n  approve-for 5m\n") {
		t.Fatalf("format:\n%s", f)
	}
}

func TestConfigJSONEmptyListsAndDefaults(t *testing.T) {
	j := DefaultConfig().JSON()
	if j.Rules == nil {
		t.Fatal("rules must be [] rather than null")
	}
	if j.ApproveFor != int(DefaultApproveFor/time.Second) || !j.Notify || j.NotifyUnlock {
		t.Fatalf("defaults: %+v", j)
	}
	if got := (&Config{ApproveFor: 90 * time.Second}).Format(); !strings.Contains(got, "approve-for 90s") {
		t.Fatalf("seconds: %s", got)
	}
}

func TestConfigFromJSONValidates(t *testing.T) {
	ok := ConfigJSON{ApproveFor: 60, Notify: true, NotifyUnlock: true}
	for name, mod := range map[string]func(*ConfigJSON){
		"too long":              func(j *ConfigJSON) { j.ApproveFor = 16 * 60 },
		"negative":              func(j *ConfigJSON) { j.ApproveFor = -1 },
		"rule too long":         func(j *ConfigJSON) { j.Rules = []RuleJSON{{Criteria: Criteria{Host: "a"}, ApproveFor: ip(3600)}} },
		"rule without criteria": func(j *ConfigJSON) { j.Rules = []RuleJSON{{ApproveFor: ip(0)}} },
		"host with space":       func(j *ConfigJSON) { j.Rules = []RuleJSON{{Criteria: Criteria{Host: "a b"}, ApproveFor: ip(0)}} },
		"key with hash":         func(j *ConfigJSON) { j.Rules = []RuleJSON{{Criteria: Criteria{Key: "a#b"}, ApproveFor: ip(0)}} },
		"bad glob":              func(j *ConfigJSON) { j.Rules = []RuleJSON{{Criteria: Criteria{Key: "[a"}, ApproveFor: ip(0)}} },
	} {
		j := ok
		mod(&j)
		if _, err := ConfigFromJSON(j); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ConfigFromJSON(ok); err != nil {
		t.Fatal(err)
	}
}

func ip(n int) *int { return &n }
