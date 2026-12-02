package main

import (
	"slices"
	"strings"
	"testing"
)

func TestDoubleDashEndsOptions(t *testing.T) {
	fs := newFlags("rm")
	verbose := fs.Bool("x", false, "")
	pos, err := parse(fs, []string{"-x", "--", "-name", "--x"})
	if err != nil || !*verbose || len(pos) != 2 || pos[0] != "-name" || pos[1] != "--x" {
		t.Fatalf("pos %q, x %v, err %v", pos, *verbose, err)
	}
}

func TestParseHosts(t *testing.T) {
	for in, want := range map[string]string{
		"github.com":                         "github.com",
		"a.example,b.example":                "a.example|b.example",
		"a.example, b.example":               "a.example|b.example",
		" a.example ,, *.prod.example.com  ": "a.example|*.prod.example.com",
		"":                                   "",
	} {
		if got := strings.Join(parseHosts(in), "|"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestEditHosts(t *testing.T) {
	cur := []string{"github.com", "a.example"}
	cases := []struct {
		name             string
		set, add, remove string
		setGiven         bool
		want             string
		wantErr          bool
	}{
		{name: "keep", want: "github.com|a.example"},
		{name: "replace", set: "x.example,y.example", setGiven: true, want: "x.example|y.example"},
		{name: "add", add: "b.example", want: "github.com|a.example|b.example"},
		{name: "add existing is a no-op", add: "github.com", want: "github.com|a.example"},
		{name: "remove", remove: "a.example", want: "github.com"},
		{name: "remove unknown", remove: "nope.example", wantErr: true},
		{name: "replace then add", set: "x.example", setGiven: true, add: "y.example", want: "x.example|y.example"},
		{name: "remove all", remove: "github.com,a.example", want: ""},
	}
	for _, tc := range cases {
		got, err := editHosts(cur, parseHosts(tc.set), tc.setGiven, parseHosts(tc.add), parseHosts(tc.remove))
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err %v", tc.name, err)
			continue
		}
		if !tc.wantErr && strings.Join(got, "|") != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, strings.Join(got, "|"), tc.want)
		}
	}
	if strings.Join(cur, "|") != "github.com|a.example" {
		t.Error("editHosts must not modify its input")
	}
}

func TestParseAliases(t *testing.T) {
	got, err := parseAliases("cloud.example.com=cloud, GitHub.com=github-work,old.example=,cloud.example.com=ce")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !slices.Equal(got["cloud.example.com"], []string{"cloud", "ce"}) || !slices.Equal(got["github.com"], []string{"github-work"}) {
		t.Fatalf("%v", got)
	}
	if a, ok := got["old.example"]; !ok || len(a) != 0 {
		t.Fatal("HOST= removes the aliases of HOST and must be kept as empty")
	}
	for _, bad := range []string{"github-work", "=x", "a=b=c"} {
		if _, err := parseAliases(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	if m, err := parseAliases(""); err != nil || len(m) != 0 {
		t.Fatalf("empty: %v %v", m, err)
	}
}

func TestEditAliases(t *testing.T) {
	cur := map[string][]string{"cloud.example.com": {"cloud"}, "github.com": {"gh"}}
	// Aliases of hosts that are gone are dropped; given hosts get exactly the given aliases;
	// HOST= removes them.
	got := editAliases(cur, []string{"cloud.example.com", "a.example"}, map[string][]string{"a.example": {"a", "b"}, "cloud.example.com": nil}, false)
	if len(got) != 1 || !slices.Equal(got["a.example"], []string{"a", "b"}) {
		t.Fatalf("%v", got)
	}
	got = editAliases(cur, []string{"cloud.example.com", "github.com"}, nil, true)
	if len(got) != 0 {
		t.Fatalf("--no-alias: %v", got)
	}
	got = editAliases(cur, []string{"cloud.example.com", "github.com"}, nil, false)
	if len(got) != 2 || !slices.Equal(cur["github.com"], []string{"gh"}) {
		t.Fatalf("keep: %v", got)
	}
}
