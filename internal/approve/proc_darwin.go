package approve

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Proc ist ein Prozess in der Elternkette des anfragenden Programms.
type Proc struct {
	PID  int
	Path string // Programmpfad laut Kernel; leer, wenn nicht lesbar
	Name string
}

// ProcessChain liest die Kette pid → Eltern → … bis launchd (höchstens max Glieder) vom Kernel.
func ProcessChain(pid, max int) []Proc {
	var chain []Proc
	for pid > 1 && len(chain) < max {
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil || int(kp.Proc.P_pid) != pid {
			break
		}
		p := Proc{PID: pid, Path: execPath(pid)}
		if p.Path != "" {
			p.Name = filepath.Base(p.Path)
		} else {
			p.Name = string(bytes.TrimRight(kp.Proc.P_comm[:], "\x00"))
		}
		chain = append(chain, p)
		pid = int(kp.Eproc.Ppid)
	}
	return chain
}

// execPath liest den Programmpfad aus KERN_PROCARGS2: int32 argc, dann der Pfad mit NUL.
func execPath(pid int) string {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) < 5 {
		return ""
	}
	_ = binary.LittleEndian.Uint32(raw[:4]) // argc
	rest := raw[4:]
	if i := bytes.IndexByte(rest, 0); i > 0 {
		return string(rest[:i])
	}
	return ""
}

// Programme, die nur weiterreichen: Für den Dialog zählt, wer darüber steht.
var passThrough = map[string]bool{
	"ssh": true, "sh": true, "bash": true, "zsh": true, "fish": true, "dash": true,
	"env": true, "login": true, "sudo": false, "nohup": true, "xargs": true,
}

// Description fasst die Kette für Dialog, Cache und Log zusammen.
type Description struct {
	Program     string // z. B. "git"; bei direktem ssh "ssh"
	ProgramPath string
	App         string // z. B. "iTerm"; leer, wenn keine App in der Kette
	AppPath     string
	Chain       []Proc
}

func Describe(chain []Proc) Description {
	d := Description{Chain: chain}
	if len(chain) == 0 {
		d.Program = "unbekanntes Programm"
		return d
	}
	for _, p := range chain {
		if appPath := appBundle(p.Path); appPath != "" {
			d.AppPath = appPath
			d.App = strings.TrimSuffix(filepath.Base(appPath), ".app")
			if !trustedApp(appPath) {
				d.App = shortPath(appPath) // z. B. ~/Evil/iTerm.app statt „iTerm“
			}
			break
		}
	}
	prog := chain[0]
	// Nur wenn ssh selbst fragt, zählt das Programm darüber (git, scp, …). Spricht ein anderes
	// Programm den Agent direkt an, wird es selbst genannt.
	if chain[0].Name == "ssh" {
		for _, p := range chain[1:] {
			if strings.HasPrefix(p.Path, d.AppPath) && d.AppPath != "" {
				break // bis zur App nur Shells: das Programm ist ssh selbst
			}
			if !passThrough[p.Name] {
				prog = p
				break
			}
		}
	}
	d.Program, d.ProgramPath = prog.Name, prog.Path
	if !trustedProgram(prog.Path) {
		d.Program = shortPath(prog.Path) // z. B. ~/x/git statt „git“
	}
	return d
}

// Ordner, deren Programme nur root oder Homebrew schreiben: dort reicht der Name.
var trustedProgramDirs = []string{
	"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/",
	"/opt/homebrew/", "/usr/local/bin/", "/usr/local/Cellar/",
	"/Library/Developer/CommandLineTools/", "/Applications/Xcode.app/",
}

func trustedProgram(path string) bool {
	for _, d := range trustedProgramDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

func trustedApp(appPath string) bool {
	return strings.HasPrefix(appPath, "/Applications/") || strings.HasPrefix(appPath, "/System/Applications/")
}

func shortPath(path string) string {
	if path == "" {
		return "unbekanntes Programm"
	}
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(path, home+"/") {
		return "~" + path[len(home):]
	}
	return path
}

// appBundle liefert das äußerste .app-Bundle, wenn path ein App-Programm ist (liegt in
// Contents/MacOS/). Werkzeuge im Bundle, z. B. git unter Xcode.app/Contents/Developer, sind
// keine App; Helfer in verschachtelten Bundles zählen zur äußeren App.
func appBundle(path string) string {
	if !strings.Contains(path, ".app/Contents/MacOS/") {
		return ""
	}
	i := strings.Index(path, ".app/")
	return path[:i+4]
}

// String liefert die Kette für das Log: ssh ← git ← zsh ← iTerm2.
func (d Description) String() string {
	names := make([]string, len(d.Chain))
	for i, p := range d.Chain {
		names[i] = p.Name
	}
	return strings.Join(names, " ← ")
}
