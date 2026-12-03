package approve

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Proc is a process in the process chain of the requesting program.
type Proc struct {
	PID  int
	Path string // program path according to the kernel; empty if not readable
	Name string
}

// ProcessChain reads the chain pid → parent → … up to launchd (at most max links) from the kernel.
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
			p.Name = commName(kp.Proc.P_comm[:])
		}
		chain = append(chain, p)
		pid = int(kp.Eproc.Ppid)
	}
	return chain
}

// commName is the kernel's short process name, up to its first NUL (the rest of the field can
// hold leftovers, e.g. "login\x00erver-3.7." under iTerm).
func commName(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// execPath is the path of the process's executable file. KERN_PROCARGS2 holds the path as it was
// passed to exec, so "/Applications/Claude.app/../../Users/x/evil" stays like that and would
// pass for an app in /Applications. The kernel's path of the file itself (proc_pidpath) has no
// "..", no symlinks and no relative parts; KERN_PROCARGS2 is only the fallback, and Describe
// trusts no path with such parts.
func execPath(pid int) string {
	if p := pidPath(pid); p != "" {
		return p
	}
	return argsPath(pid)
}

// pidPath is proc_pidpath from libproc: proc_info(PROC_INFO_CALL_PIDINFO, pid,
// PROC_PIDPATHINFO), the path of the executable's vnode.
func pidPath(pid int) string {
	const (
		procInfoCallPidInfo = 2
		procPidPathInfo     = 11
		maxSize             = 4 * 1024 // PROC_PIDPATHINFO_MAXSIZE
	)
	buf := make([]byte, maxSize)
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPidInfo, uintptr(pid), procPidPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return ""
	}
	if i := bytes.IndexByte(buf, 0); i > 0 {
		return string(buf[:i])
	}
	return ""
}

// argsPath reads the path from KERN_PROCARGS2: int32 argc, then the NUL-terminated path.
func argsPath(pid int) string {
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

// Programs that only pass things through: for the dialog, what counts is who is above them.
var passThrough = map[string]bool{
	"ssh": true, "sh": true, "bash": true, "zsh": true, "fish": true, "dash": true,
	"env": true, "login": true, "sudo": false, "nohup": true, "xargs": true,
}

// Description summarises the chain for dialog, cache and log.
type Description struct {
	Program     string // e.g. "git"; "ssh" for direct ssh
	ProgramPath string
	App         string // e.g. "iTerm"; empty if there is no app in the chain
	AppPath     string
	Chain       []Proc
}

// Requester names who asked, for dialogs and the log: “git, Claude”, or only “sshvault” when
// the program is the app's own executable (no path from inside the bundle).
func (d Description) Requester() string {
	switch {
	case d.App == "" || d.App == d.Program:
		return d.Program
	case d.AppPath != "" && strings.HasPrefix(d.ProgramPath, d.AppPath+"/"):
		return d.App
	default:
		return d.Program + ", " + d.App
	}
}

func Describe(chain []Proc) Description {
	d := Description{Chain: chain}
	if len(chain) == 0 {
		d.Program = "unknown program"
		return d
	}
	for _, p := range chain {
		if appPath := appBundle(p.Path); appPath != "" {
			d.AppPath = appPath
			d.App = strings.TrimSuffix(filepath.Base(appPath), ".app")
			if !trustedApp(appPath) {
				d.App = shortPath(appPath) // e.g. ~/Evil/iTerm.app instead of “iTerm”
			}
			break
		}
	}
	prog := chain[0]
	// Only if ssh itself is asking does the program above it count (git, scp, …). If another
	// program talks to the agent directly, that program itself is named.
	if chain[0].Name == "ssh" {
		for _, p := range chain[1:] {
			if strings.HasPrefix(p.Path, d.AppPath) && d.AppPath != "" {
				break // only shells up to the app: the program is ssh itself
			}
			if p.Name == "login" {
				break // a terminal session starts here (root, path not readable): ssh was typed in it
			}
			if !passThrough[p.Name] {
				prog = p
				break
			}
		}
	}
	d.Program, d.ProgramPath = prog.Name, prog.Path
	if !trustedProgram(prog.Path) {
		d.Program = shortPath(prog.Path) // e.g. ~/x/git instead of “git”
	}
	return d
}

// Directories whose programs only root or Homebrew can write: there the name is enough.
var trustedProgramDirs = []string{
	"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/",
	"/opt/homebrew/", "/usr/local/bin/", "/usr/local/Cellar/",
	"/Library/Developer/CommandLineTools/", "/Applications/Xcode.app/",
}

func trustedProgram(path string) bool {
	if !cleanPath(path) {
		return false
	}
	for _, d := range trustedProgramDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

func trustedApp(appPath string) bool {
	return cleanPath(appPath) &&
		(strings.HasPrefix(appPath, "/Applications/") || strings.HasPrefix(appPath, "/System/Applications/"))
}

// cleanPath reports an absolute path without "..", "." or doubled slashes. Only such a path
// says by its prefix where the file is; filepath.Clean is no way out, because a symlink before
// the ".." moves the real target elsewhere.
func cleanPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path
}

func shortPath(path string) string {
	if path == "" {
		return "unknown program"
	}
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(path, home+"/") {
		return "~" + path[len(home):]
	}
	return path
}

// appBundle returns the outermost .app bundle if path is an app executable (located in
// Contents/MacOS/). Tools inside the bundle, e.g. git under Xcode.app/Contents/Developer, are
// not an app; helpers in nested bundles count towards the outer app.
func appBundle(path string) string {
	if !strings.Contains(path, ".app/Contents/MacOS/") {
		return ""
	}
	if !cleanPath(path) {
		return path // where the bundle is cannot be told: the whole path, never trusted
	}
	i := strings.Index(path, ".app/")
	return path[:i+4]
}

// String returns the chain for the log: ssh ← git ← zsh ← iTerm2.
func (d Description) String() string {
	names := make([]string, len(d.Chain))
	for i, p := range d.Chain {
		names[i] = p.Name
	}
	return strings.Join(names, " ← ")
}
