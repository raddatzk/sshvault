package agent

import (
	"errors"
	"net"
	"path"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrHostNotAllowed: the key is restricted to other hosts (vault entry "hosts").
var ErrHostNotAllowed = errors.New("sshvault: key not allowed for this host")

// HostMatches reports whether a host with the given names (from known_hosts) and host key
// fingerprint matches one of the patterns. Patterns are ssh_config-style globs on host names
// ("[host]:port" is matched on the host), or an exact "SHA256:" fingerprint.
func HostMatches(patterns, names []string, fp string) bool {
	for _, p := range patterns {
		if strings.HasPrefix(p, "SHA256:") {
			if p == fp {
				return true
			}
			continue
		}
		p = strings.ToLower(stripPort(p))
		for _, n := range names {
			if ok, _ := path.Match(p, strings.ToLower(n)); ok {
				return true
			}
		}
	}
	return false
}

func stripPort(h string) string {
	if strings.HasPrefix(h, "[") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			return host
		}
	}
	return h
}

func (s *session) hostNames(k ssh.PublicKey) []string {
	if s.agent.HostNames == nil {
		return nil
	}
	return s.agent.HostNames(k)
}

// offerFor selects the keys to offer. Without session-bind (ssh-add -L, old clients) all keys
// are listed; signing still enforces the hosts. With session-bind only the keys for that host
// are offered, or the unrestricted ones if none match. This keeps servers from seeing (and
// rejecting) a long list of unrelated keys ("Too many authentication failures").
func (s *session) offerFor(entries []Entry) []Entry {
	s.mu.Lock()
	b := s.binding
	s.mu.Unlock()
	if b == nil {
		return entries
	}
	names, fp := s.hostNames(b.hostKey), ssh.FingerprintSHA256(b.hostKey)
	var scoped, open []Entry
	for _, e := range entries {
		switch {
		case len(e.Hosts) == 0:
			open = append(open, e)
		case HostMatches(e.Hosts, names, fp):
			scoped = append(scoped, e)
		}
	}
	if len(scoped) > 0 {
		return scoped
	}
	return open
}
