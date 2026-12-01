package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// capture runs the CLI with args and returns exit code, stdout and stderr.
func capture(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, _ := os.Pipe()
	rErr, wErr, _ := os.Pipe()
	os.Stdout, os.Stderr = wOut, wErr
	code := run(args)
	wOut.Close()
	wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	out, _ := io.ReadAll(rOut)
	errOut, _ := io.ReadAll(rErr)
	return code, string(out), string(errOut)
}

// isolate makes sure no command can reach a real vault, helper or Secure Enclave: anything
// past the help would fail and return exit code 1.
func isolate(t *testing.T) {
	t.Setenv("SSHVAULT_HOME", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("SSHVAULT_VAULT", filepath.Join(t.TempDir(), "missing-vault"))
	t.Setenv("SSHVAULT_SE", "/nonexistent/sshvault-se")
}

var flagToken = regexp.MustCompile(`--[a-z][a-z-]*`)

func TestEveryCommandHasHelp(t *testing.T) {
	isolate(t)
	for _, c := range commands {
		t.Run(c.Name, func(t *testing.T) {
			code, out, errOut := capture(t, append(strings.Fields(c.Name), "--help")...)
			if code != 0 || errOut != "" {
				t.Fatalf("--help: exit %d, stderr %q", code, errOut)
			}
			if !strings.HasPrefix(out, "Usage: sshvault "+c.Name) {
				t.Fatalf("--help output starts with %q", firstLine(out))
			}
			if c.Summary == "" || len(c.Examples) == 0 {
				t.Error("command needs a summary and at least one example")
			}
			for _, alias := range [][]string{{"-h"}, {"help"}} {
				args := append(strings.Fields(c.Name), alias...)
				if alias[0] == "help" {
					args = append([]string{"help"}, strings.Fields(c.Name)...)
				}
				code2, out2, _ := capture(t, args...)
				if code2 != 0 || out2 != out {
					t.Errorf("%v: exit %d, output differs from --help", args, code2)
				}
			}
			// Every option used in the examples or details must exist in the options list.
			options := out[strings.Index(out, "\n"):]
			if i := strings.Index(out, "\nOptions:\n"); i >= 0 {
				options = out[i:]
			} else {
				options = ""
			}
			for _, text := range append(c.Examples, c.Details) {
				for _, f := range flagToken.FindAllString(text, -1) {
					if f == "--help" {
						continue
					}
					if !strings.Contains(options, "  "+f+" ") && !strings.Contains(options, "  "+f+"\n") {
						t.Errorf("%q is used in the help text but is not an option of %s", f, c.Name)
					}
				}
			}
		})
	}
}

func TestEveryDispatchedCommandIsRegistered(t *testing.T) {
	groupsOnly := map[string]bool{"help": true, "recovery": true, "device": true}
	for name := range commandFuncs() {
		if !groupsOnly[name] && lookup(name) == nil {
			t.Errorf("command %q has no help entry", name)
		}
	}
	for _, c := range commands {
		if _, ok := commandFuncs()[strings.Fields(c.Name)[0]]; !ok {
			t.Errorf("help entry %q has no command", c.Name)
		}
		found := false
		for _, g := range groups {
			found = found || c.Group == g
		}
		if !found {
			t.Errorf("%q: unknown group %q", c.Name, c.Group)
		}
	}
}

func TestOverviewAndVersion(t *testing.T) {
	isolate(t)
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}} {
		code, out, _ := capture(t, args...)
		if code != 0 || !strings.Contains(out, "Usage: sshvault COMMAND") {
			t.Errorf("%v: exit %d, %q", args, code, firstLine(out))
		}
		for _, c := range commands {
			if !strings.Contains(out, "  "+c.Name+" ") {
				t.Errorf("%v: overview misses %q", args, c.Name)
			}
		}
	}
	if code, _, errOut := capture(t); code != 2 || !strings.Contains(errOut, "Usage: sshvault COMMAND") {
		t.Errorf("no arguments: exit %d", code)
	}
	for _, args := range [][]string{{"version"}, {"--version"}} {
		if code, out, _ := capture(t, args...); code != 0 || !strings.HasPrefix(out, "sshvault ") {
			t.Errorf("%v: exit %d, %q", args, code, out)
		}
	}
	if code, out, _ := capture(t, "help", "environment"); code != 0 || !strings.Contains(out, "SSHVAULT_HOME") {
		t.Errorf("help environment: exit %d", code)
	}
	if code, out, _ := capture(t, "help", "device"); code != 0 || !strings.Contains(out, "device rm") {
		t.Errorf("help device: exit %d, %q", code, out)
	}
}

func TestUsageErrorsAreShort(t *testing.T) {
	isolate(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"keygen"}, "sshvault keygen: expected NAME"},
		{[]string{"keygen", "x", "--bogus"}, "sshvault keygen: unknown option --bogus"},
		{[]string{"export", "x", "--out"}, "sshvault export: option needs a value: --out"},
		{[]string{"export", "github"}, "sshvault export: --out FILE is required"},
		{[]string{"list", "extra"}, "sshvault list: unexpected argument"},
		{[]string{"hosts", "prod", "a.example"}, "give hosts with --hosts"},
		{[]string{"recovery"}, "sshvault recovery setup: missing subcommand"},
		{[]string{"device", "nope"}, "unknown subcommand"},
		{[]string{"help", "nope"}, "unknown command"},
		{[]string{"nope"}, "unknown command \"nope\""},
	}
	for _, tc := range cases {
		code, out, errOut := capture(t, tc.args...)
		if code != 2 || !strings.Contains(errOut, tc.want) || out != "" {
			t.Errorf("%v: exit %d, stderr %q, stdout %q", tc.args, code, errOut, firstLine(out))
		}
		if len(strings.Split(strings.TrimSpace(errOut), "\n")) > 3 {
			t.Errorf("%v: usage errors must be short, got:\n%s", tc.args, errOut)
		}
		if !strings.Contains(errOut, "sshvault help") {
			t.Errorf("%v: no pointer to the help", tc.args)
		}
	}
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}
