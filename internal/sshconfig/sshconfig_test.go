package sshconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func pub(t *testing.T) ssh.PublicKey {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return s.PublicKey()
}

func keys(t *testing.T) []Key {
	return []Key{
		{Name: "github", PublicKey: pub(t), Comment: "me", Hosts: []string{"github.com"}},
		{Name: "github-work", PublicKey: pub(t), Hosts: []string{"github.com"}, Aliases: map[string][]string{"github.com": {"github-work"}}},
		{Name: "prod", PublicKey: pub(t), Hosts: []string{"*.prod.example.com", "SHA256:abc"}},
		{Name: "old/../weird name", PublicKey: pub(t), Hosts: []string{"[git.example.com]:2222"}, Aliases: map[string][]string{"[git.example.com]:2222": {"gitex"}}},
		// One key, several hosts, an alias for only one of them.
		{Name: "personal", PublicKey: pub(t), Hosts: []string{"cloud.example.com", "gitlab.com"}, Aliases: map[string][]string{"cloud.example.com": {"cloud", "ce"}}},
		{Name: "any", PublicKey: pub(t)}, // no hosts: not part of the generated config
	}
}

func TestWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sshvault")
	if err := Write(dir, "/sock/sshvault.sock", keys(t)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(raw)
	for _, want := range []string{
		"Host github-work\n  HostName github.com\n  IdentityFile " + filepath.Join(dir, "github-work.pub") + "\n  IdentitiesOnly yes\n  IdentityAgent /sock/sshvault.sock\n",
		"Host github.com\n  IdentityFile " + filepath.Join(dir, "github.pub") + "\n",
		"Host *.prod.example.com\n",
		"Host gitex\n  HostName git.example.com\n  Port 2222\n",
		"Host cloud ce\n  HostName cloud.example.com\n  IdentityFile " + filepath.Join(dir, "personal.pub") + "\n",
		"Host gitlab.com\n  IdentityFile " + filepath.Join(dir, "personal.pub") + "\n",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config missing:\n%s\n--- got:\n%s", want, cfg)
		}
	}
	if strings.Index(cfg, "Host github-work") > strings.Index(cfg, "Host github.com") {
		t.Error("alias blocks must come before host blocks")
	}
	if strings.Contains(cfg, "Host cloud.example.com") {
		t.Error("a host with an alias is selected only through its alias")
	}
	if strings.Contains(cfg, "SHA256:abc") || strings.Contains(cfg, "any.pub") {
		t.Error("fingerprint patterns and unscoped keys do not belong in ssh_config")
	}
	if strings.Contains(cfg, "..") || strings.Contains(cfg, "weird name") {
		t.Error("key names must be sanitised for file names")
	}
	for _, f := range []string{"github.pub", "github-work.pub", "prod.pub"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil || !strings.HasPrefix(string(b), "ssh-ed25519 ") {
			t.Errorf("%s: %v %.20q", f, err, b)
		}
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
}

func TestWriteRemovesStaleFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sshvault")
	all := keys(t)
	Write(dir, "/s", all)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0o600)
	if err := Write(dir, "/s", all[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "prod.pub")); !os.IsNotExist(err) {
		t.Error("stale .pub not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Error("foreign files must be left alone")
	}
}

// The real OpenSSH must read the generated file as intended (ssh -G prints the effective
// configuration without connecting).
func TestOpenSSHReadsGeneratedConfig(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh")
	}
	dir := filepath.Join(t.TempDir(), "sshvault")
	if err := Write(dir, "/sock/sshvault.sock", keys(t)); err != nil {
		t.Fatal(err)
	}
	effective := func(host string) string {
		out, err := exec.Command(sshPath, "-G", "-F", filepath.Join(dir, "config"), host).Output()
		if err != nil {
			t.Fatalf("ssh -G %s: %v", host, err)
		}
		return string(out)
	}
	work := effective("github-work")
	for _, want := range []string{"hostname github.com", "identityfile " + filepath.Join(dir, "github-work.pub"), "identitiesonly yes", "identityagent /sock/sshvault.sock"} {
		if !strings.Contains(work, want+"\n") {
			t.Errorf("github-work: missing %q", want)
		}
	}
	if strings.Contains(work, "github.pub") {
		t.Error("github-work must not also get the personal key")
	}
	gh := effective("github.com")
	if !strings.Contains(gh, "identityfile "+filepath.Join(dir, "github.pub")+"\n") || strings.Contains(gh, "github-work.pub") {
		t.Errorf("github.com picks the wrong keys:\n%s", grep(gh, "identityfile"))
	}
	if !strings.Contains(effective("ce"), "hostname cloud.example.com\n") {
		t.Error("second alias ce does not reach cloud.example.com")
	}
	cloud := effective("cloud")
	if !strings.Contains(cloud, "hostname cloud.example.com\n") || !strings.Contains(cloud, "identityfile "+filepath.Join(dir, "personal.pub")+"\n") {
		t.Errorf("cloud:\n%s", grep(cloud, "identityfile"))
	}
	if !strings.Contains(effective("gitex"), "port 2222\n") {
		t.Error("gitex: port missing")
	}
}

func grep(s, prefix string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
