package main

import (
	"os"
	"path/filepath"
	"strings"
)

// expandHome resolves a leading "~/": the agent's LaunchAgent inside the app bundle cannot name
// per-user paths (SMAppService plists are part of the signed bundle).
func expandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return p
}

// openLog opens the agent log for appending (directory 0700, file 0600). A log larger than
// maxSize is moved to <path>.1 first, so it cannot grow without bound.
func openLog(path string, maxSize int64) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxSize {
		os.Rename(path, path+".1")
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
}
