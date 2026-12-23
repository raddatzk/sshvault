package approve

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sshvault/internal/agent"
)

func TestConfigAllow(t *testing.T) {
	c, err := ParseConfig(strings.NewReader("approve-for 2m\nmatch key a\n  approve-for 1m\nmatch key b host github.com app Claude program git\n  approve-for 5m\n  notify no\n"))
	if err != nil {
		t.Fatal(err)
	}
	cr := Criteria{Key: "b", Host: "github.com", App: "Claude", Program: "git"}
	if err := c.Allow(cr, UntilLock); err != nil {
		t.Fatal(err)
	}
	if err := c.Allow(Criteria{Key: "new", Program: "git"}, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	// The newest rule first, one rule per criteria, and its notify setting stays.
	want := "match key new program git\n  approve-for 15m\n\nmatch key b host github.com app Claude program git\n  approve-for until-lock\n  notify no\n\nmatch key a\n"
	if got := c.Format(); !strings.Contains(got, want) {
		t.Fatalf("config:\n%s\nwant:\n%s", got, want)
	}
	before := c.Format()
	for _, bad := range []struct {
		cr Criteria
		d  time.Duration
	}{{Criteria{}, time.Minute}, {cr, 16 * time.Minute}, {cr, -time.Second}, {Criteria{Host: "a b"}, time.Minute}} {
		if c.Allow(bad.cr, bad.d) == nil {
			t.Errorf("%+v %v: error expected", bad.cr, bad.d)
		}
	}
	if c.Format() != before {
		t.Fatal("a refused rule must not change the config")
	}
}

func TestParseAllowFor(t *testing.T) {
	for in, want := range map[string]time.Duration{"15m": 15 * time.Minute, "0": 0, "until-lock": UntilLock} {
		if d, err := ParseAllowFor(in); err != nil || d != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
	for _, bad := range []string{"", "16m", "forever"} {
		if _, err := ParseAllowFor(bad); err == nil {
			t.Errorf("%q: error expected", bad)
		}
	}
}

// Only a signature that no rule covers yet offers an approval in its notification.
func TestAuditOffersApproval(t *testing.T) {
	f := newFixture(t, "match key ruled\n  approve-for 5m\nmatch key silent\n  notify no\nmatch key loud\n  notify yes\n")
	var plain int
	var offers []Criteria
	au := &Audit{Approver: f.a, File: filepath.Join(t.TempDir(), "sign.log"), Log: quiet,
		Notify: func(string, string) { plain++ },
		Offer:  func(_, text string, cr Criteria) { offers = append(offers, cr) }}
	au.Record(agent.Event{Request: f.req("github"), Alg: "ssh-ed25519"})
	want := Criteria{Key: "github", Host: "github.com", App: "iTerm", Program: "git"}
	if plain != 0 || len(offers) != 1 || offers[0] != want {
		t.Fatalf("plain %d, offers %+v, want %+v", plain, offers, want)
	}
	au.Record(agent.Event{Request: f.req("ruled"), Alg: "ssh-ed25519"})
	if plain != 1 || len(offers) != 1 {
		t.Fatalf("covered by a rule: plain %d, offers %+v", plain, offers)
	}
	au.Record(agent.Event{Request: f.req("silent"), Alg: "ssh-ed25519"})
	au.Record(agent.Event{Request: f.req("github"), Err: errors.New("canceled")})
	if plain != 1 || len(offers) != 1 {
		t.Fatalf("notify no or denied: plain %d, offers %+v", plain, offers)
	}
	au.Record(agent.Event{Request: f.req("loud"), Alg: "ssh-ed25519"})
	if len(offers) != 2 {
		t.Fatal("a rule that only sets notify still leaves the approval open")
	}
}
