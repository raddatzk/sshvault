package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandHome(t *testing.T) {
	home, _ := os.UserHomeDir()
	for in, want := range map[string]string{
		"~/Library/Logs/sshvault/agent.log": filepath.Join(home, "Library/Logs/sshvault/agent.log"),
		"/tmp/x.log":                        "/tmp/x.log",
		"~other/x":                          "~other/x",
	} {
		if got := expandHome(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestOpenLogCreatesPrivateFileAndRotates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "agent.log")
	f, err := openLog(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("first run, more than ten bytes\n")
	f.Close()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("log mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
	// Over the limit: the old log moves to agent.log.1, a new one starts.
	f, err = openLog(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("second\n")
	f.Close()
	old, _ := os.ReadFile(path + ".1")
	cur, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(old), "first run") || string(cur) != "second\n" {
		t.Fatalf("rotation: old %q, current %q", old, cur)
	}
}
