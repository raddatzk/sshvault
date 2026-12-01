package approve

import (
	"bytes"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// HostNames sucht den Host-Key in known_hosts-Dateien und liefert die Namen, unter denen
// er eingetragen ist. session-bind liefert nur den Host-Key, nicht den eingetippten Namen.
// Gehashte Einträge (|1|…) lassen sich nicht zurückrechnen und werden übersprungen.
func HostNames(hostKey ssh.PublicKey, files ...string) []string {
	if hostKey == nil {
		return nil
	}
	want := hostKey.Marshal()
	seen := map[string]bool{}
	var names []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for len(raw) > 0 {
			marker, hosts, pub, _, rest, err := ssh.ParseKnownHosts(raw)
			if err != nil {
				break
			}
			raw = rest
			if marker != "" || !bytes.Equal(pub.Marshal(), want) {
				continue // @revoked / @cert-authority oder anderer Schlüssel
			}
			for _, h := range hosts {
				if strings.HasPrefix(h, "|") {
					continue
				}
				h = stripPort(h)
				if !seen[h] {
					seen[h] = true
					names = append(names, h)
				}
			}
		}
	}
	// Namen vor IP-Adressen, damit der Dialog „github.com“ zeigt und nicht „140.82.…“.
	sortNamesFirst(names)
	return names
}

func stripPort(h string) string {
	if strings.HasPrefix(h, "[") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			return host
		}
	}
	return strings.ToLower(h)
}

func sortNamesFirst(names []string) {
	isIP := func(s string) bool { return net.ParseIP(s) != nil }
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && isIP(names[j-1]) && !isIP(names[j]); j-- {
			names[j-1], names[j] = names[j], names[j-1]
		}
	}
}
