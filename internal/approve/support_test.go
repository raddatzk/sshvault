package approve

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseConfig(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(`
# Kommentar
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
		{[]string{"github.com"}, "SHA256:x", "work", 5 * time.Minute},    // nur host
		{[]string{"github.com"}, "SHA256:x", "github", 30 * time.Second}, // host 5m, key 30s: kürzer gewinnt
		{[]string{"db.prod.example.com"}, "SHA256:x", "work", 0},         // Muster
		{nil, "SHA256:abc", "work", 0},                                   // per Fingerprint
		{[]string{"other.org"}, "SHA256:x", "work", 2 * time.Minute},     // Standard
		{[]string{"other.org"}, "SHA256:x", "prod-db", 0},                // nur key
		{nil, "", "work", 2 * time.Minute},                               // unbekannter Host
		{[]string{"github.com"}, "", "work", 2 * time.Minute},            // ohne session-bind keine host-Regel
	}
	for _, tc := range cases {
		if got := c.ApproveForRequest(tc.names, tc.fp, tc.key); got != tc.want {
			t.Errorf("%v %s %s: %v, erwartet %v", tc.names, tc.fp, tc.key, got, tc.want)
		}
	}
}

func TestConfigDefaultsAndErrors(t *testing.T) {
	c, err := LoadConfig(filepath.Join(t.TempDir(), "fehlt"))
	if err != nil || c.ApproveFor != time.Minute || !c.Notify {
		t.Fatalf("Standard: %+v %v", c, err)
	}
	for name, text := range map[string]string{
		"zu lang":          "approve-for 1h",
		"negativ":          "approve-for -1m",
		"unlesbar":         "approve-for bald",
		"unbekannt":        "approve-forever 1m",
		"regel ohne wert":  "host a.example\n",
		"notify im block":  "host a\n approve-for 1m\n notify yes",
		"host ohne muster": "host\n approve-for 1m",
	} {
		if _, err := ParseConfig(strings.NewReader(text)); err == nil {
			t.Errorf("%s: Fehler erwartet", name)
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

	got := HostNames(key, f1, f2, filepath.Join(dir, "fehlt"))
	want := []string{"github.com", "git.example.com", "140.82.121.4"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("HostNames: %v, erwartet %v", got, want)
	}
	if HostNames(nil, f1) != nil {
		t.Fatal("ohne Host-Key keine Namen")
	}
}

func TestProcessChainOfThisProcess(t *testing.T) {
	chain := ProcessChain(os.Getpid(), 10)
	if len(chain) < 2 {
		t.Fatalf("Kette zu kurz: %+v", chain)
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	got, _ := filepath.EvalSymlinks(chain[0].Path)
	if chain[0].PID != os.Getpid() || got != exe {
		t.Fatalf("erstes Glied: %+v, erwartet %s", chain[0], exe)
	}
	if chain[1].PID != os.Getppid() {
		t.Fatalf("Eltern: %d, erwartet %d", chain[1].PID, os.Getppid())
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
		t.Errorf("ssh direkt: %+v", d)
	}
	d = Describe([]Proc{ssh, Proc{Name: "launchd-helper", Path: "/usr/local/bin/tool"}})
	if d.Program != "launchd-helper" || d.App != "" {
		t.Errorf("ohne App: %+v", d)
	}
	// Echte Kette vom 1. Dez. 2026: git aus Xcode ist ein Kommandozeilenwerkzeug im Bundle,
	// keine App. Erwartet: Programm git, App IntelliJ IDEA.
	xcodeGit := Proc{Name: "git", Path: "/Applications/Xcode.app/Contents/Developer/usr/bin/git"}
	idea := Proc{Name: "idea", Path: "/Applications/IntelliJ IDEA.app/Contents/MacOS/idea"}
	d = Describe([]Proc{ssh, xcodeGit, zsh, idea})
	if d.Program != "git" || d.App != "IntelliJ IDEA" || d.AppPath != "/Applications/IntelliJ IDEA.app" {
		t.Errorf("git aus Xcode in IntelliJ: Programm %q, App %q (%s)", d.Program, d.App, d.AppPath)
	}
	// Verschachtelte Helfer-Bundles: die äußere App zählt.
	helper := Proc{Name: "Code Helper (Plugin)", Path: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"}
	d = Describe([]Proc{ssh, git, helper})
	if d.Program != "git" || d.App != "Visual Studio Code" {
		t.Errorf("VS Code: Programm %q, App %q", d.Program, d.App)
	}
	// Review M4: Programme außerhalb der System- und Homebrew-Ordner mit Pfad zeigen, Apps
	// außerhalb von /Applications ebenso; ein direkter Agent-Client (nicht ssh) wird benannt.
	home, _ := os.UserHomeDir()
	fakeGit := Proc{Name: "git", Path: home + "/x/git"}
	fakeApp := Proc{Name: "iTerm2", Path: home + "/Evil/iTerm.app/Contents/MacOS/iTerm2"}
	d = Describe([]Proc{ssh, fakeGit, zsh, fakeApp})
	if d.Program != "~/x/git" || d.App != "~/Evil/iTerm.app" {
		t.Errorf("verdächtige Pfade: Programm %q, App %q", d.Program, d.App)
	}
	python := Proc{Name: "python3", Path: "/usr/bin/python3"}
	d = Describe([]Proc{python, git, zsh, iterm})
	if d.Program != "python3" || d.ProgramPath != "/usr/bin/python3" {
		t.Errorf("direkter Agent-Client: Programm %q", d.Program)
	}
	if Describe(nil).Program == "" {
		t.Error("leere Kette braucht einen Namen")
	}
}
