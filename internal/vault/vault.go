// Package vault implements the vault in iCloud Drive (DESIGN.md, “Cryptography & Key
// hierarchy” and “File format”).
//
//	<Dir>/manifest.json      vault ID, counter, devices with wrapped vault key,
//	                         hash of every entry file, HMAC over everything
//	<Dir>/keys/<id>.json     name, comment, public key, nonce, ciphertext
//
// What is readable without unlocking (List) is not authenticated: it only serves to display
// public keys. Everything that leads to a signature goes through Unlock and checks the
// HMAC, counter, vault binding, file hash and AEAD.
package vault

import (
	"crypto"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

const (
	formatVersion = 1
	manifestName  = "manifest.json"
	keysDirName   = "keys"
)

var (
	ErrNotInitialized = errors.New("sshvault: no vault in this directory (sshvault init)")
	ErrExists         = errors.New("sshvault: this directory already contains a vault")
	ErrTampered       = errors.New("sshvault: vault tampered with or damaged")
	ErrRollback       = errors.New("sshvault: manifest is older than the last one seen; was it rolled back?")
	ErrVaultMismatch  = errors.New("sshvault: vault or vault key does not match this device's binding. If it was rotated on another Mac: run sshvault rebind and compare the fingerprint there; otherwise do not rebind")
	ErrUnknownDevice  = errors.New("sshvault: this device is not registered in the vault")
	ErrNotFound       = errors.New("sshvault: entry not found")
	ErrDuplicate      = errors.New("sshvault: name or key is already in the vault")
	ErrEvicted        = errors.New("sshvault: file has been evicted by iCloud (download: brctl download <path>)")
	ErrNotBound       = errors.New("sshvault: this device is not bound to any vault (sshvault init, later pair/recover)")
	ErrAlreadyBound   = errors.New("sshvault: this device is already bound to a vault; create a new one only with --replace")
)

// ErrNewerVersion: the vault contains data from a newer sshvault (unknown fields or a higher
// format). Such data is still refused like tampering (errors.Is(err, ErrTampered) is true),
// because an attacker could add unknown fields as well; only the message differs.
var ErrNewerVersion = errors.New("sshvault: vault written by a newer sshvault")

type newerVersionError struct{ what, detail string }

func (e newerVersionError) Error() string {
	return fmt.Sprintf("sshvault: %s was written by a newer sshvault (%s) – update sshvault on this Mac "+
		"(brew upgrade sshvault). If all Macs run the same version, treat it as tampering.", e.what, e.detail)
}

func (e newerVersionError) Is(target error) bool {
	return target == ErrNewerVersion || target == ErrTampered
}

func newerVersion(what, detail string) error { return newerVersionError{what: what, detail: detail} }

func tampered(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrTampered}, args...)...)
}

// Enclave wraps and unwraps the vault key. In production the Swift helper with the
// Secure Enclave (internal/enclave), in tests a double.
type Enclave interface {
	// Wrap wraps for a public device key (X9.63, 65 bytes).
	Wrap(devicePublicKey, plaintext []byte) ([]byte, error)
	// Unwrap unwraps with this Mac's device key; may trigger Touch ID.
	Unwrap(blob []byte, reason string) ([]byte, error)
}

// Device is this Mac.
type Device struct {
	ID        string
	Name      string
	PublicKey []byte
}

// Manifest is manifest.json. Field order and types determine the canonical form for the MAC.
type Manifest struct {
	Format  int               `json:"format"`
	VaultID string            `json:"vault_id"`
	Counter uint64            `json:"counter"`
	Devices []DeviceRecord    `json:"devices"`
	Entries map[string]string `json:"entries"` // entry ID → SHA-256 of the entry file
	// Recovery is optional (omitempty): manifests without recovery keep their canonical form.
	Recovery *RecoveryRecord `json:"recovery,omitempty"`
	MAC      []byte          `json:"mac"`
}

type DeviceRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	PublicKey  []byte `json:"public_key"`
	WrappedKey []byte `json:"wrapped_key"`
	Added      string `json:"added"`
}

type entryFile struct {
	Format    int    `json:"format"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Comment   string `json:"comment"`
	PublicKey string `json:"public_key"` // authorized_keys line without comment
	Created   string `json:"created"`
	// Hosts and Aliases are optional (omitempty): entries without them keep their bytes and hash.
	Hosts   []string `json:"hosts,omitempty"`
	Aliases aliasMap `json:"aliases,omitempty"` // host → ssh_config aliases

	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Info describes an entry without secrets.
type Info struct {
	ID        string
	Name      string
	Comment   string
	PublicKey ssh.PublicKey
	Created   string
	Hosts     []string            // see Meta
	Aliases   map[string][]string // host → aliases, see Meta
}

type Vault struct {
	Dir     string
	State   *State
	Enclave Enclave
	Device  Device
	// Fetch asks iCloud Drive for the current version of a vault file (sshvault-se download).
	// Reading the local copy alone does not always bring in a change from another Mac. Best
	// effort; nil does nothing (tests, a vault outside iCloud Drive).
	Fetch func(path string)
}

func (v *Vault) manifestPath() string       { return filepath.Join(v.Dir, manifestName) }
func (v *Vault) entryPath(id string) string { return filepath.Join(v.Dir, keysDirName, id+".json") }

// readManifest reads manifest.json without checking the MAC.
func (v *Vault) readManifest() (Manifest, error) {
	var m Manifest
	raw, err := readFile(v.manifestPath())
	if errors.Is(err, os.ErrNotExist) {
		if b, berr := v.State.bound(); berr == nil && b != nil {
			return m, tampered("manifest.json is missing, but the device is bound to vault %s", b.VaultID)
		}
		return m, ErrNotInitialized
	}
	if err != nil {
		return m, err
	}
	if err := decodeStrict(raw, &m); err != nil {
		var uf unknownFieldError
		if errors.As(err, &uf) {
			return m, newerVersion("manifest.json", uf.Error())
		}
		return m, tampered("manifest.json: %v", err)
	}
	if m.Format > formatVersion {
		return m, newerVersion("manifest.json", fmt.Sprintf("format %d", m.Format))
	}
	if m.Format != formatVersion {
		return m, fmt.Errorf("sshvault: vault format %d is not supported", m.Format)
	}
	if m.Entries == nil {
		m.Entries = map[string]string{}
	}
	return m, nil
}

func (v *Vault) writeManifest(m Manifest, macKey []byte) error {
	mac, err := manifestMAC(macKey, m)
	if err != nil {
		return err
	}
	m.MAC = mac
	raw, err := jsonIndent(m)
	if err != nil {
		return err
	}
	return writeFileAtomic(v.manifestPath(), raw)
}

// Init creates a new vault with this device and binds the device to it. If the device is
// already bound, only with replaceBinding: otherwise a deleted manifest would be silently
// replaced by a new vault.
func (v *Vault) Init(replaceBinding bool) error {
	if _, err := readFile(v.manifestPath()); err == nil || errors.Is(err, ErrEvicted) {
		return ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if b, err := v.State.bound(); err != nil {
		return err
	} else if b != nil && !replaceBinding {
		return ErrAlreadyBound
	}
	if len(v.Device.PublicKey) == 0 || v.Device.ID == "" {
		return errors.New("sshvault: device without key or ID")
	}
	vaultKey := randomBytes(vaultKeySize)
	defer clear(vaultKey)
	wrapped, err := v.Enclave.Wrap(v.Device.PublicKey, vaultKey)
	if err != nil {
		return fmt.Errorf("sshvault: wrapping vault key: %w", err)
	}
	m := Manifest{
		Format:  formatVersion,
		VaultID: newID(),
		Counter: 1,
		Devices: []DeviceRecord{{
			ID: v.Device.ID, Name: v.Device.Name, PublicKey: v.Device.PublicKey,
			WrappedKey: wrapped, Added: now(),
		}},
		Entries: map[string]string{},
	}
	keys, err := deriveKeys(vaultKey, m.VaultID)
	if err != nil {
		return err
	}
	defer keys.clear()
	if err := os.MkdirAll(filepath.Join(v.Dir, keysDirName), 0o700); err != nil {
		return err
	}
	if err := v.writeManifest(m, keys.mac); err != nil {
		return err
	}
	return v.State.bind(binding{VaultID: m.VaultID, KeyID: keys.keyID, Counter: m.Counter})
}

// List reads the public parts of the entries from the manifest without unlocking.
// Not authenticated; only checks that the files match the hashes in the manifest.
// Faulty entries are missing from the list and reported in the error (errors.Join); the
// rest remain usable, e.g. when iCloud delivers the manifest before the entry file.
func (v *Vault) List() ([]Info, error) {
	m, err := v.readManifest()
	if err != nil {
		return nil, err
	}
	return v.listFrom(m)
}

func (v *Vault) listFrom(m Manifest) ([]Info, error) {
	infos := make([]Info, 0, len(m.Entries))
	var problems []error
	for id, hash := range m.Entries {
		e, err := v.readEntry(id, hash)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		info, err := e.info()
		if err != nil {
			problems = append(problems, err)
			continue
		}
		infos = append(infos, info)
	}
	sortInfos(infos)
	return infos, errors.Join(problems...)
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (v *Vault) readEntry(id, hash string) (entryFile, error) {
	var e entryFile
	if !uuidPattern.MatchString(id) {
		return e, tampered("invalid entry ID %q", id)
	}
	raw, err := readFile(v.entryPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return e, tampered("entry %s is missing", id)
	}
	if err != nil {
		return e, err
	}
	if fileHash(raw) != hash {
		return e, tampered("entry %s has been modified", id)
	}
	if err := decodeStrict(raw, &e); err != nil {
		var uf unknownFieldError
		if errors.As(err, &uf) {
			return e, newerVersion("entry "+id, uf.Error())
		}
		return e, tampered("entry %s: %v", id, err)
	}
	if e.Format > formatVersion {
		return e, newerVersion("entry "+id, fmt.Sprintf("format %d", e.Format))
	}
	if e.ID != id || e.Format != formatVersion {
		return e, tampered("entry %s does not belong here", id)
	}
	return e, nil
}

func (e entryFile) info() (Info, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.PublicKey))
	if err != nil {
		return Info{}, tampered("entry %s: public key: %v", e.ID, err)
	}
	// Hosts and alias come from iCloud and end up in the generated ssh config: validate them
	// like user input. Normalisation must not change them (they were stored normalised).
	meta, err := Meta{Hosts: e.Hosts, Aliases: e.Aliases}.normalize()
	if err != nil || strings.Join(meta.Hosts, "\x00") != strings.Join(e.Hosts, "\x00") || !sameAliases(meta.Aliases, e.Aliases) {
		return Info{}, tampered("entry %s: invalid hosts or alias", e.ID)
	}
	return Info{ID: e.ID, Name: printable(e.Name), Comment: printable(e.Comment), PublicKey: pub, Created: e.Created,
		Hosts: meta.Hosts, Aliases: meta.Aliases}, nil
}

// printable replaces control characters: names and comments come from iCloud and end up in
// the terminal (sshvault list, ssh-add -L) and later in the approval dialog.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}

// Unlock unwraps the vault key via the Secure Enclave and checks the manifest, the
// binding to vault ID and key ID, and the counter.
func (v *Vault) Unlock(reason string) (*Unlocked, error) {
	return v.unlock(reason, true)
}

// Inspect unlocks like Unlock, but without a binding: for pairing and after a rotation.
// The caller must have the user confirm the fingerprint before calling Bind –
// otherwise an attacker with iCloud access could substitute a vault of their own.
func (v *Vault) Inspect(reason string) (*Unlocked, error) {
	return v.unlock(reason, false)
}

func (v *Vault) unlock(reason string, requireBinding bool) (*Unlocked, error) {
	m, err := v.readManifest()
	if err != nil {
		return nil, err
	}
	bound, err := v.State.bound()
	if err != nil {
		return nil, err
	}
	if requireBinding {
		if bound == nil {
			// No trust on first use: an attacker with write access to iCloud can build a
			// vault of their own for the public device key. Binding happens only
			// explicitly (init, pair, rebind, recover).
			return nil, ErrNotBound
		}
		if bound.VaultID != m.VaultID {
			return nil, ErrVaultMismatch
		}
	}
	i := slices.IndexFunc(m.Devices, func(d DeviceRecord) bool { return d.ID == v.Device.ID })
	if i < 0 || string(m.Devices[i].PublicKey) != string(v.Device.PublicKey) {
		return nil, ErrUnknownDevice
	}
	vaultKey, err := v.Enclave.Unwrap(m.Devices[i].WrappedKey, reason)
	if err != nil {
		return nil, fmt.Errorf("sshvault: unwrapping vault key: %w", err)
	}
	u, err := v.newUnlocked(vaultKey, m)
	if err != nil {
		return nil, err
	}
	if requireBinding {
		if bound.KeyID != u.keys.keyID {
			err = ErrVaultMismatch
		} else {
			err = v.State.observe(m.VaultID, m.Counter)
		}
		if err != nil {
			u.Close()
			return nil, err
		}
	}
	return u, nil
}

// newUnlocked takes ownership of vaultKey (overwritten on Close) and checks the MAC of m.
func (v *Vault) newUnlocked(vaultKey []byte, m Manifest) (*Unlocked, error) {
	if len(vaultKey) != vaultKeySize {
		clear(vaultKey)
		return nil, tampered("vault key has %d bytes", len(vaultKey))
	}
	keys, err := deriveKeys(vaultKey, m.VaultID)
	if err != nil {
		clear(vaultKey)
		return nil, err
	}
	u := &Unlocked{v: v, vaultID: m.VaultID, keys: keys, vaultKey: vaultKey}
	if err := u.verifyMAC(m); err != nil {
		u.Close()
		return nil, err
	}
	return u, nil
}

// Unlocked holds the vault key and derived keys in memory. Every operation re-reads and
// re-checks the manifest, because iCloud can change it at any time.
type Unlocked struct {
	v        *Vault
	vaultID  string
	keys     derivedKeys
	vaultKey []byte // for pairing, recovery and rotation
}

func (u *Unlocked) Close() {
	u.keys.clear()
	clear(u.vaultKey)
}

func (u *Unlocked) verifyMAC(m Manifest) error {
	want, err := manifestMAC(u.keys.mac, m)
	if err != nil {
		return err
	}
	if len(m.MAC) == 0 || !hmacEqual(m.MAC, want) {
		return tampered("manifest HMAC does not match")
	}
	return nil
}

// load reads the manifest and checks the MAC, vault ID and counter.
func (u *Unlocked) load() (Manifest, error) {
	m, err := u.v.readManifest()
	if err != nil {
		return m, err
	}
	if m.VaultID != u.vaultID {
		return m, ErrVaultMismatch
	}
	if err := u.verifyMAC(m); err != nil {
		return m, err
	}
	return m, u.v.State.observe(m.VaultID, m.Counter)
}

// commit writes a modified manifest with an incremented counter.
func (u *Unlocked) commit(m Manifest) error {
	m.Counter++
	if err := u.v.writeManifest(m, u.keys.mac); err != nil {
		return err
	}
	return u.v.State.observe(m.VaultID, m.Counter)
}

// List is like Vault.List, but from the verified manifest (HMAC, counter).
func (u *Unlocked) List() ([]Info, error) {
	m, err := u.load()
	if err != nil {
		return nil, err
	}
	return u.v.listFrom(m)
}

// Import encrypts a private key into the vault.
func (u *Unlocked) Import(key crypto.PrivateKey, name, comment string) (Info, error) {
	return u.importEntry(key, name, comment, Meta{})
}

func (u *Unlocked) importEntry(key crypto.PrivateKey, name, comment string, meta Meta) (Info, error) {
	meta, err := meta.normalize()
	if err != nil {
		return Info{}, err
	}
	name, err = checkName(name)
	if err != nil {
		return Info{}, err
	}
	comment = printable(comment)
	signer, _, err := newSigner(key)
	if err != nil {
		return Info{}, err
	}
	release := func() {} // the caller owns key; do not overwrite anything here
	defer release()
	pub := signer.PublicKey()

	m, err := u.load()
	if err != nil {
		return Info{}, err
	}
	for id, hash := range m.Entries {
		e, err := u.v.readEntry(id, hash)
		if err != nil {
			return Info{}, err
		}
		other, err := e.info()
		if err != nil {
			return Info{}, err
		}
		if other.Name == name || string(other.PublicKey.Marshal()) == string(pub.Marshal()) {
			return Info{}, fmt.Errorf("%w: %s", ErrDuplicate, other.Name)
		}
	}
	if err := u.checkAliasFree(m, meta.Aliases, ""); err != nil {
		return Info{}, err
	}

	block, err := ssh.MarshalPrivateKey(key, comment)
	if err != nil {
		return Info{}, err
	}
	plaintext := pem.EncodeToMemory(block)
	clear(block.Bytes)
	defer clear(plaintext)

	e := entryFile{
		Format:    formatVersion,
		ID:        newID(),
		Name:      name,
		Comment:   comment,
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Created:   now(),
		Hosts:     meta.Hosts,
		Aliases:   meta.Aliases,
	}
	e.Nonce, e.Ciphertext, err = seal(u.keys.entry, entryAAD(u.vaultID, e.ID, e.Format, pub), plaintext)
	if err != nil {
		return Info{}, err
	}
	raw, err := jsonIndent(e)
	if err != nil {
		return Info{}, err
	}
	// First the entry file, then the manifest: if it aborts in between, only an orphaned
	// file remains, which Verify reports.
	if err := writeFileAtomic(u.v.entryPath(e.ID), raw); err != nil {
		return Info{}, err
	}
	m.Entries[e.ID] = fileHash(raw)
	if err := u.commit(m); err != nil {
		return Info{}, err
	}
	return e.info()
}

// checkName trims a key name and refuses an empty one or one with control characters.
func checkName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || printable(name) != name {
		return "", errors.New("sshvault: name is missing or contains control characters")
	}
	return name, nil
}

// Remove removes an entry by name or ID.
func (u *Unlocked) Remove(nameOrID string) (Info, error) {
	m, err := u.load()
	if err != nil {
		return Info{}, err
	}
	var target *Info
	for id, hash := range m.Entries {
		e, err := u.v.readEntry(id, hash)
		if err != nil {
			if id == nameOrID && uuidPattern.MatchString(id) {
				// Broken entry: still removable by ID.
				target = &Info{ID: id}
				break
			}
			continue
		}
		if id == nameOrID || e.Name == nameOrID {
			info, _ := e.info()
			target = &info
			break
		}
	}
	if target == nil {
		return Info{}, fmt.Errorf("%w: %s", ErrNotFound, nameOrID)
	}
	delete(m.Entries, target.ID)
	if err := u.commit(m); err != nil {
		return Info{}, err
	}
	if err := os.Remove(u.v.entryPath(target.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return *target, err
	}
	return *target, nil
}

// Signer decrypts an entry. release overwrites the plaintext as far as possible.
func (u *Unlocked) Signer(id string) (ssh.Signer, func(), error) {
	signer, _, release, err := u.signerWithInfo(id)
	return signer, release, err
}

// signerWithInfo additionally returns the entry's verified metadata.
func (u *Unlocked) signerWithInfo(id string) (ssh.Signer, Info, func(), error) {
	m, err := u.load()
	if err != nil {
		return nil, Info{}, nil, err
	}
	hash, ok := m.Entries[id]
	if !ok {
		return nil, Info{}, nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	e, err := u.v.readEntry(id, hash)
	if err != nil {
		return nil, Info{}, nil, err
	}
	info, err := e.info()
	if err != nil {
		return nil, Info{}, nil, err
	}
	signer, release, err := u.decrypt(e)
	return signer, info, release, err
}

// decryptPlain returns the private key in OpenSSH format; the caller overwrites it.
func (u *Unlocked) decryptPlain(e entryFile) ([]byte, Info, error) {
	info, err := e.info()
	if err != nil {
		return nil, Info{}, err
	}
	plaintext, err := open(u.keys.entry, entryAAD(u.vaultID, e.ID, e.Format, info.PublicKey), e.Nonce, e.Ciphertext)
	return plaintext, info, err
}

func (u *Unlocked) decrypt(e entryFile) (ssh.Signer, func(), error) {
	plaintext, info, err := u.decryptPlain(e)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plaintext)
	key, err := ssh.ParseRawPrivateKey(plaintext)
	if err != nil {
		return nil, nil, tampered("entry %s: %v", e.ID, err)
	}
	signer, release, err := newSigner(key)
	if err != nil {
		return nil, nil, err
	}
	if string(signer.PublicKey().Marshal()) != string(info.PublicKey.Marshal()) {
		release()
		return nil, nil, tampered("entry %s: private and public key do not match", e.ID)
	}
	return signer, release, nil
}

// Verify decrypts every entry and reports files in keys/ that the manifest does not know.
func (u *Unlocked) Verify() ([]Info, error) {
	m, err := u.load()
	if err != nil {
		return nil, err
	}
	infos := make([]Info, 0, len(m.Entries))
	for id, hash := range m.Entries {
		e, err := u.v.readEntry(id, hash)
		if err != nil {
			return nil, err
		}
		_, release, err := u.decrypt(e)
		if err != nil {
			return nil, err
		}
		release()
		info, _ := e.info()
		infos = append(infos, info)
	}
	sortInfos(infos)

	files, err := os.ReadDir(filepath.Join(u.v.Dir, keysDirName))
	if err != nil {
		return nil, err
	}
	var unknown []string
	for _, f := range files {
		name := f.Name()
		id, isJSON := strings.CutSuffix(name, ".json")
		if strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".icloud") {
			continue // evicted entry, detected on read
		}
		if _, known := m.Entries[id]; !isJSON || !known {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		return infos, tampered("unknown files in keys/: %s", strings.Join(unknown, ", "))
	}
	return infos, nil
}

func sortInfos(infos []Info) {
	slices.SortFunc(infos, func(a, b Info) int { return strings.Compare(a.Name, b.Name) })
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }
