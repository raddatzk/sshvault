package vault

import (
	"crypto"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Meta assigns a key to hosts (DESIGN.md, "Hosts and aliases").
//
//   - Hosts: host name patterns as in ssh_config (github.com, *.prod.example.com) or a host key
//     fingerprint (SHA256:…). The agent offers the key only for matching hosts and refuses to
//     sign for any other host (checked against the host key from session-bind).
//   - Aliases: per concrete host optional ssh_config Host aliases (github.com → github-work for
//     a second account, cloud.example.com → cloud, ce as short names). Only used to generate
//     ~/.ssh/sshvault/config; they select, they do not enforce. A host with aliases is selected
//     only through them.
type Meta struct {
	Hosts   []string
	Aliases map[string][]string // host → aliases
}

var (
	hostPattern  = regexp.MustCompile(`^[a-z0-9*?._\-:\[\]]{1,253}$`)
	fpPattern    = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=?$`)
	aliasPattern = regexp.MustCompile(`^[A-Za-z0-9._\-]{1,64}$`)
)

// normalize validates m and lower-cases host names. Everything ends up in a generated
// ssh_config, so only a conservative character set is allowed.
func (m Meta) normalize() (Meta, error) {
	out := Meta{}
	seen := map[string]bool{}
	for _, h := range m.Hosts {
		if !strings.HasPrefix(h, "SHA256:") {
			h = strings.ToLower(h)
		}
		switch {
		case fpPattern.MatchString(h):
		case hostPattern.MatchString(h):
		default:
			return Meta{}, fmt.Errorf("sshvault: invalid host %q (host name pattern or SHA256: fingerprint)", h)
		}
		if seen[h] {
			return Meta{}, fmt.Errorf("sshvault: host %q listed twice", h)
		}
		seen[h] = true
		out.Hosts = append(out.Hosts, h)
	}
	used := map[string]bool{}
	for host, aliases := range m.Aliases {
		h := strings.ToLower(host)
		for _, alias := range aliases {
			if alias == "" {
				continue
			}
			if !seen[h] {
				return Meta{}, fmt.Errorf("sshvault: alias %q is for host %q, which is not assigned", alias, host)
			}
			if !concreteHost(h) {
				return Meta{}, fmt.Errorf("sshvault: alias %q needs a concrete host to connect to, not %q", alias, host)
			}
			if !aliasPattern.MatchString(alias) {
				return Meta{}, fmt.Errorf("sshvault: invalid alias %q (letters, digits, . _ -)", alias)
			}
			if used[alias] || seen[strings.ToLower(alias)] {
				return Meta{}, fmt.Errorf("sshvault: alias %q is used twice or is also a host", alias)
			}
			used[alias] = true
			if out.Aliases == nil {
				out.Aliases = map[string][]string{}
			}
			out.Aliases[h] = append(out.Aliases[h], alias)
		}
	}
	return out, nil
}

// aliasMap is how an entry stores its aliases: host → list. It also reads a single string per
// host, as v0.1.0-40 wrote it for a short while (one alias per host).
type aliasMap map[string][]string

func (a *aliasMap) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	out := aliasMap{}
	for host, v := range raw {
		var one string
		if err := json.Unmarshal(v, &one); err == nil {
			out[host] = []string{one}
			continue
		}
		var list []string
		if err := json.Unmarshal(v, &list); err != nil {
			return fmt.Errorf("aliases of %q: %w", host, err)
		}
		out[host] = list
	}
	*a = out
	return nil
}

// sameAliases compares two alias maps (order of a host's aliases counts).
func sameAliases(a, b map[string][]string) bool {
	return maps.EqualFunc(a, b, slices.Equal[[]string])
}

// concreteHost: a host name without wildcards (an alias can connect to it).
func concreteHost(h string) bool {
	return !strings.HasPrefix(h, "SHA256:") && !strings.ContainsAny(h, "*?")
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

// SetMeta replaces the hosts and aliases of an entry (rewritten like Rename).
func (u *Unlocked) SetMeta(nameOrID string, meta Meta) (Info, error) {
	meta, err := meta.normalize()
	if err != nil {
		return Info{}, err
	}
	return u.rewrite(nameOrID, func(m Manifest, e *entryFile) error {
		if err := u.checkAliasFree(m, meta.Aliases, e.ID); err != nil {
			return err
		}
		e.Hosts, e.Aliases = meta.Hosts, meta.Aliases
		return nil
	})
}

// Rename gives an entry a new name; key, comment, hosts and aliases stay. The name only lives
// in the entry file (not in the encrypted key, not in the AAD), so this is a rewrite like
// SetMeta. Approval rules that name the key are the caller's business (they are local).
func (u *Unlocked) Rename(nameOrID, newName string) (Info, error) {
	newName, err := checkName(newName)
	if err != nil {
		return Info{}, err
	}
	return u.rewrite(nameOrID, func(m Manifest, e *entryFile) error {
		if e.Name == newName {
			return fmt.Errorf("sshvault: the key is already called %q", newName)
		}
		for id, hash := range m.Entries {
			if id == e.ID {
				continue
			}
			other, err := u.v.readEntry(id, hash)
			if err != nil {
				continue // like find: a broken entry's name is not trustworthy
			}
			if other.Name == newName {
				return fmt.Errorf("%w: %s", ErrDuplicate, newName)
			}
		}
		e.Name = newName
		return nil
	})
}

// rewrite changes an entry's metadata with edit and stores it re-encrypted under a new ID,
// written before the manifest, like a rotation: an interruption never leaves a broken entry
// behind (rewriting in place would, between file and manifest).
func (u *Unlocked) rewrite(nameOrID string, edit func(Manifest, *entryFile) error) (Info, error) {
	old, info, err := u.find(nameOrID)
	if err != nil {
		return Info{}, err
	}
	m, err := u.load()
	if err != nil {
		return Info{}, err
	}
	e := old
	if err := edit(m, &e); err != nil {
		return Info{}, err
	}
	plaintext, _, err := u.decryptPlain(old)
	if err != nil {
		return Info{}, err
	}
	defer clear(plaintext)
	e.ID = newID()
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

// checkAliasFree makes sure no other entry (except skipID) uses one of the aliases.
func (u *Unlocked) checkAliasFree(m Manifest, aliases map[string][]string, skipID string) error {
	if len(aliases) == 0 {
		return nil
	}
	for id, hash := range m.Entries {
		if id == skipID {
			continue
		}
		e, err := u.v.readEntry(id, hash)
		if err != nil {
			continue
		}
		for _, others := range e.Aliases {
			for _, list := range aliases {
				for _, alias := range list {
					if slices.Contains(others, alias) {
						return fmt.Errorf("%w: alias %q is used by %s", ErrDuplicate, alias, e.Name)
					}
				}
			}
		}
	}
	return nil
}
