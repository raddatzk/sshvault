package sshconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIncluded(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	os.MkdirAll(sshDir, 0o700)
	userConfig := filepath.Join(sshDir, "config")
	generated := filepath.Join(sshDir, "sshvault", "config")

	if ok, err := Included(userConfig, generated, home); err != nil || ok {
		t.Fatalf("missing ~/.ssh/config: %v %v", ok, err)
	}
	for content, want := range map[string]bool{
		"Include ~/.ssh/sshvault/config\nHost *\n  User x\n":  true,
		"include sshvault/config\n":                           true, // relative to ~/.ssh
		"Include " + generated + "\n":                         true,
		"Include=\"~/.ssh/sshvault/config\"\n":                true,
		"Include ~/.ssh/other ~/.ssh/sshvault/*\n":            true, // glob
		"  Include ~/.ssh/sshvault/config  # sshvault\n":      true,
		"# Include ~/.ssh/sshvault/config\n":                  false,
		"Include ~/.ssh/other\n":                              false,
		"Host github.com\n  Include ~/.ssh/sshvault/config\n": false, // only for one host
		"Match all\nInclude ~/.ssh/sshvault/config\n":         false,
	} {
		os.WriteFile(userConfig, []byte(content), 0o600)
		got, err := Included(userConfig, generated, home)
		if err != nil || got != want {
			t.Errorf("%q: %v (%v), want %v", content, got, err, want)
		}
	}
}
