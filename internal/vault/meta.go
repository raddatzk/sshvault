package vault

import (
	"crypto"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Meta assigns a key to hosts (DESIGN.md, "Hosts and aliases").
//
//   - Hosts: host name patterns as in ssh_config (github.com, *.prod.example.com) or a host key
//     fingerprint (SHA256:…). The agent offers the key only for matching hosts and refuses to
//     sign for any other host (checked against the host key from session-bind).
//   - Alias: an ssh_config Host alias (e.g. github-work) for a second account on the same
//     service. Only used to generate ~/.ssh/sshvault/config; it selects, it does not enforce.
type Meta struct {
	Hosts []string
	Alias string
}

var (
	hostPattern  = regexp.MustCompile(`^[a-z0-9*?._\-:\[\]]{1,253}$`)
	fpPattern    = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=?$`)
	aliasPattern = regexp.MustCompile(`^[A-Za-z0-9._\-]{1,64}$`)
)

// normalize validates m and lower-cases host names. Everything ends up in a generated
// ssh_config, so only a conservative character set is allowed.
func (m Meta) normalize() (Meta, error) {
	out := Meta{Alias: m.Alias}
	seen := map[string]bool{}
	concrete := false
	for _, h := range m.Hosts {
		if !strings.HasPrefix(h, "SHA256:") {
			h = strings.ToLower(h)
		}
		switch {
		case fpPattern.MatchString(h):
		case hostPattern.MatchString(h):
			if !strings.ContainsAny(h, "*?") {
				concrete = true
			}
		default:
			return Meta{}, fmt.Errorf("sshvault: invalid host %q (host name pattern or SHA256: fingerprint)", h)
		}
		if seen[h] {
			return Meta{}, fmt.Errorf("sshvault: host %q listed twice", h)
		}
		seen[h] = true
		out.Hosts = append(out.Hosts, h)
	}
	if m.Alias != "" {
		if !aliasPattern.MatchString(m.Alias) {
			return Meta{}, fmt.Errorf("sshvault: invalid alias %q (letters, digits, . _ -)", m.Alias)
		}
		if !concrete {
			return Meta{}, fmt.Errorf("sshvault: alias %q needs at least one concrete host (no wildcard) to connect to", m.Alias)
		}
	}
	return out, nil
}

// HostName is the host an alias connects to: the first concrete host name.
func (i Info) HostName() string {
	for _, h := range i.Hosts {
		if !strings.HasPrefix(h, "SHA256:") && !strings.ContainsAny(h, "*?") {
			return h
		}
	}
	return ""
}

// ImportWithMeta is Import plus host assignment.
func (u *Unlocked) ImportWithMeta(key crypto.PrivateKey, name, comment string, meta Meta) (Info, error) {
	return u.importEntry(key, name, comment, meta)
}

// GenerateWithMeta is Generate plus host assignment.
func (u *Unlocked) GenerateWithMeta(typ, name, comment string, meta Meta) (Info, error) {
	key, cleanup, err := generateKey(typ)
	if err != nil {
		return Info{}, err
	}
	defer cleanup()
	return u.importEntry(key, name, comment, meta)
}

// SetMeta replaces the hosts and alias of an entry. The entry is re-encrypted under a new ID
// and written before the manifest, like a rotation: an interruption never leaves a broken
// entry behind (rewriting in place would, between file and manifest).
func (u *Unlocked) SetMeta(nameOrID string, meta Meta) (Info, error) {
	meta, err := meta.normalize()
	if err != nil {
		return Info{}, err
	}
	old, info, err := u.find(nameOrID)
	if err != nil {
		return Info{}, err
	}
	m, err := u.load()
	if err != nil {
		return Info{}, err
	}
	if err := u.checkAliasFree(m, meta.Alias, old.ID); err != nil {
		return Info{}, err
	}
	plaintext, _, err := u.decryptPlain(old)
	if err != nil {
		return Info{}, err
	}
	defer clear(plaintext)
	e := old
	e.ID = newID()
	e.Hosts, e.Alias = meta.Hosts, meta.Alias
	e.Nonce, e.Ciphertext, err = seal(u.keys.entry, entryAAD(u.vaultID, e.ID, e.Format, info.PublicKey), plaintext)
	if err != nil {
		return Info{}, err
	}
	raw, err := jsonIndent(e)
	if err != nil {
		return Info{}, err
	}
	if err := writeFileAtomic(u.v.entryPath(e.ID), raw); err != nil {
		return Info{}, err
	}
	delete(m.Entries, old.ID)
	m.Entries[e.ID] = fileHash(raw)
	if err := u.commit(m); err != nil {
		os.Remove(u.v.entryPath(e.ID))
		return Info{}, err
	}
	os.Remove(u.v.entryPath(old.ID))
	return e.info()
}

// checkAliasFree makes sure no other entry (except skipID) uses alias.
func (u *Unlocked) checkAliasFree(m Manifest, alias, skipID string) error {
	if alias == "" {
		return nil
	}
	for id, hash := range m.Entries {
		if id == skipID {
			continue
		}
		e, err := u.v.readEntry(id, hash)
		if err == nil && e.Alias == alias {
			return fmt.Errorf("%w: alias %q is used by %s", ErrDuplicate, alias, e.Name)
		}
	}
	return nil
}
