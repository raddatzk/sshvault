package sshconfig

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Included reports whether userConfig (~/.ssh/config) includes the generated file for all hosts:
// an Include line before the first Host or Match block whose path (after ~ expansion, relative
// to ~/.ssh, glob allowed) matches generated. A missing userConfig counts as not included.
func Included(userConfig, generated, home string) (bool, error) {
	f, err := os.Open(userConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		kw, rest, _ := strings.Cut(line, " ")
		if k, v, ok := strings.Cut(kw, "="); ok {
			kw, rest = k, v+" "+rest
		}
		switch strings.ToLower(kw) {
		case "host", "match":
			return false, nil
		case "include":
			for _, p := range strings.Fields(rest) {
				p = strings.Trim(p, `"=`)
				switch {
				case strings.HasPrefix(p, "~/"):
					p = filepath.Join(home, p[2:])
				case !filepath.IsAbs(p):
					p = filepath.Join(home, ".ssh", p)
				}
				if ok, _ := filepath.Match(p, generated); ok || p == generated {
					return true, nil
				}
			}
		}
	}
	return false, sc.Err()
}
