package approve

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseConfig(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
# comment
approve-for 2m
notify no

host github.com *.github.com   # GitHub
  approve-for 5m
host *.prod.example.com SHA256:abc
  approve-for 0
key prod*
  approve-for 0
key github
  approve-for 30s
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ApproveFor != 2*time.Minute || c.Notify {
		t.Fatalf("global: %v %v", c.ApproveFor, c.Notify)
	}
	cases := []struct {
		names []string
		fp    string
		key   string
		want  time.Duration
	}{
		{[]string{"github.com"}, "SHA256:x", "work", 5 * time.Minute},    // host only
		{[]string{"github.com"}, "SHA256:x", "github", 30 * time.Second}, // host 5m, key 30s: shorter wins
		{[]string{"db.prod.example.com"}, "SHA256:x", "work", 0},         // pattern
		{nil, "SHA256:abc", "work", 0},                                   // by fingerprint
		{[]string{"other.org"}, "SHA256:x", "work", 2 * time.Minute},     // default
		{[]string{"other.org"}, "SHA256:x", "prod-db", 0},                // key only
		{nil, "", "work", 2 * time.Minute},                               // unknown host
		{[]string{"github.com"}, "", "work", 2 * time.Minute},            // no host rule without session-bind
	}
	for _, tc := range cases {
		if got := c.ApproveForRequest(tc.names, tc.fp, tc.key); got != tc.want {
			t.Errorf("%v %s %s: %v, want %v", tc.names, tc.fp, tc.key, got, tc.want)
		}
	}
}

func TestConfigDefaultsAndErrors(t *testing.T) {
	c, err := LoadConfig(filepath.Join(t.TempDir(), "missing"))
	if err != nil || c.ApproveFor != time.Minute || !c.Notify {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for name, text := range map[string]string{
		"too long":               "approve-for 1h",
		"negative":               "approve-for -1m",
		"unreadable":             "approve-for soon",
		"unknown":                "approve-forever 1m",
		"rule without value":     "host a.example\n",
		"notify-unlock in block": "host a\n approve-for 1m\n notify-unlock yes",
		"host without pattern":   "host\n approve-for 1m",
	} {
		if _, err := ParseConfig(strings.NewReader(text)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestHostNamesFromKnownHosts(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	key := s.PublicKey()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	o, _ := ssh.NewSignerFromKey(other)
	line := func(hosts string, k ssh.PublicKey) string {
		return hosts + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + "\n"
	}
	dir := t.TempDir()
	f1 := filepath.Join(dir, "known_hosts")
	os.WriteFile(f1, []byte(
		line("140.82.121.4,GitHub.com", key)+
			line("|1|aGFzaA==|aGFzaA== ", key)+
			line("other.org", o.PublicKey())+
			"@revoked evil.org "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))+"\n"), 0o600)
	f2 := filepath.Join(dir, "global")
	os.WriteFile(f2, []byte(line("[git.example.com]:2222", key)), 0o600)

	got := HostNames(key, f1, f2, filepath.Join(dir, "missing"))
	want := []string{"github.com", "git.example.com", "140.82.121.4"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("HostNames: %v, want %v", got, want)
	}
	if HostNames(nil, f1) != nil {
		t.Fatal("no names without a host key")
	}
}

func TestProcessChainOfThisProcess(t *testing.T) {
	chain := ProcessChain(os.Getpid(), 10)
	if len(chain) < 2 {
		t.Fatalf("chain too short: %+v", chain)
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	got, _ := filepath.EvalSymlinks(chain[0].Path)
	if chain[0].PID != os.Getpid() || got != exe {
		t.Fatalf("first link: %+v, want %s", chain[0], exe)
	}
	if chain[1].PID != os.Getppid() {
		t.Fatalf("parent: %d, want %d", chain[1].PID, os.Getppid())
	}
}

// The kernel keeps the path as it was passed to exec, ".." included: a program started as
// /Applications/Claude.app/../../Users/x/evil would otherwise pass for one in /Applications.
// The chain has to carry the file's real path.
func TestProcessChainUsesTheRealPath(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "Fake.app", "Contents", "MacOS")
	if err := os.MkdirAll(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	// Through a bundle that exists, back up to /bin/sleep.
	dotted := bundle + strings.Repeat("/..", strings.Count(bundle, "/")) + "/bin/sleep"
	cmd := exec.Command(dotted, "5")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	chain := ProcessChain(cmd.Process.Pid, 1)
	if len(chain) != 1 || chain[0].Path != "/bin/sleep" || chain[0].Name != "sleep" {
		t.Fatalf("started as %s: %+v, want /bin/sleep", dotted, chain)
	}
}

func TestDescribe(t *testing.T) {
	iterm := Proc{Name: "iTerm2", Path: "/Applications/iTerm.app/Contents/MacOS/iTerm2"}
	ssh := Proc{Name: "ssh", Path: "/usr/bin/ssh"}
	git := Proc{Name: "git", Path: "/opt/homebrew/bin/git"}
	zsh := Proc{Name: "zsh", Path: "/bin/zsh"}
	login := Proc{Name: "login", Path: "/usr/bin/login"}

	d := Describe([]Proc{ssh, git, zsh, login, iterm})
	if d.Program != "git" || d.App != "iTerm" || d.String() != "ssh ← git ← zsh ← login ← iTerm2" {
		t.Errorf("git push: %+v / %s", d, d)
	}
	d = Describe([]Proc{ssh, zsh, login, iterm})
	if d.Program != "ssh" || d.ProgramPath != "/usr/bin/ssh" || d.App != "iTerm" {
		t.Errorf("direct ssh: %+v", d)
	}
	// iTerm as it really is: login runs as root (no path readable, only its kernel name) and
	// iTerm's server sits between login and the app, outside the app bundle.
	rootLogin := Proc{Name: commName([]byte("login\x00erver-3.7.")), Path: ""}
	server := Proc{Name: "iTermServer-3.7.9", Path: "/Users/x/Library/Application Support/iTerm2/iTermServer-3.7.9"}
	d = Describe([]Proc{ssh, zsh, rootLogin, server, iterm})
	if d.Program != "ssh" || d.App != "iTerm" {
		t.Errorf("direct ssh in iTerm: %+v", d)
	}
	d = Describe([]Proc{ssh, git, zsh, rootLogin, server, iterm})
	if d.Program != "git" {
		t.Errorf("git in iTerm: %+v", d)
	}
	d = Describe([]Proc{ssh, Proc{Name: "launchd-helper", Path: "/usr/local/bin/tool"}})
	if d.Program != "launchd-helper" || d.App != "" {
		t.Errorf("without app: %+v", d)
	}
	// Real chain from 1 Dec 2026: git from Xcode is a command line tool inside the bundle,
	// not an app. Expected: program git, app IntelliJ IDEA.
	xcodeGit := Proc{Name: "git", Path: "/Applications/Xcode.app/Contents/Developer/usr/bin/git"}
	idea := Proc{Name: "idea", Path: "/Applications/IntelliJ IDEA.app/Contents/MacOS/idea"}
	d = Describe([]Proc{ssh, xcodeGit, zsh, idea})
	if d.Program != "git" || d.App != "IntelliJ IDEA" || d.AppPath != "/Applications/IntelliJ IDEA.app" {
		t.Errorf("git from Xcode in IntelliJ: program %q, app %q (%s)", d.Program, d.App, d.AppPath)
	}
	// Nested helper bundles: the outer app counts.
	helper := Proc{Name: "Code Helper (Plugin)", Path: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"}
	d = Describe([]Proc{ssh, git, helper})
	if d.Program != "git" || d.App != "Visual Studio Code" {
		t.Errorf("VS Code: program %q, app %q", d.Program, d.App)
	}
	// Review M4: show programs outside the system and Homebrew directories with their path,
	// likewise apps outside /Applications; a direct agent client (not ssh) is named.
	home, _ := os.UserHomeDir()
	fakeGit := Proc{Name: "git", Path: home + "/x/git"}
	fakeApp := Proc{Name: "iTerm2", Path: home + "/Evil/iTerm.app/Contents/MacOS/iTerm2"}
	d = Describe([]Proc{ssh, fakeGit, zsh, fakeApp})
	if d.Program != "~/x/git" || d.App != "~/Evil/iTerm.app" {
		t.Errorf("suspicious paths: program %q, app %q", d.Program, d.App)
	}
	// Paths with ".." (only if the real path could not be read): the prefix proves nothing,
	// so they are shown in full and never count as /Applications or a system folder.
	dottedGit := Proc{Name: "git", Path: "/opt/homebrew/../../Users/x/evil/git"}
	dottedApp := Proc{Name: "Claude", Path: "/Applications/Claude.app/../../Users/x/Evil.app/Contents/MacOS/Claude"}
	d = Describe([]Proc{ssh, dottedGit, zsh, dottedApp})
	if d.Program != dottedGit.Path || d.App == "Claude" || d.AppPath == "/Applications/Claude.app" {
		t.Errorf("paths with ..: program %q, app %q (%s)", d.Program, d.App, d.AppPath)
	}
	python := Proc{Name: "python3", Path: "/usr/bin/python3"}
	d = Describe([]Proc{python, git, zsh, iterm})
	if d.Program != "python3" || d.ProgramPath != "/usr/bin/python3" {
		t.Errorf("direct agent client: program %q", d.Program)
	}
	if Describe(nil).Program == "" {
		t.Error("an empty chain needs a name")
	}
}

func TestRequester(t *testing.T) {
	for _, c := range []struct {
		d    Description
		want string
	}{
		{Description{Program: "git", ProgramPath: "/usr/bin/git", App: "Claude", AppPath: "/Applications/Claude.app"}, "git, Claude"},
		{Description{Program: "/Applications/sshvault.app/Contents/MacOS/sshvault",
			ProgramPath: "/Applications/sshvault.app/Contents/MacOS/sshvault", App: "sshvault", AppPath: "/Applications/sshvault.app"}, "sshvault"},
		{Description{Program: "ssh", ProgramPath: "/usr/bin/ssh"}, "ssh"},
		{Description{Program: "zsh", ProgramPath: "/bin/zsh", App: "zsh"}, "zsh"},
	} {
		if got := c.d.Requester(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.d, got, c.want)
		}
	}
}
