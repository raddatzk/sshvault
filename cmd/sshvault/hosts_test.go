package main

import (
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
