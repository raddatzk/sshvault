package vault

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Devices (DESIGN.md, “Device Pairing & iCloud Sync”): pairing with two checks, removal, rotation.
//
//  1. The new device creates pairing/<id>.json and shows the request's pairing code.
//  2. The old device shows the same code, the user compares and confirms; the old device
//     wraps the vault key for the new one and shows the vault fingerprint.
//  3. The new device unlocks without a binding (Inspect), shows the fingerprint, the user
//     compares, and only then does it bind itself (Bind).

const (
	pairingDirName = "pairing"
	pairingTTL     = 15 * time.Minute
)

func ecdhP256() ecdh.Curve { return ecdh.P256() }

// Fingerprint renders a key ID in a comparable form: 16 characters of Crockford Base32
// (80 bits), e.g. “7K2Q-DM9X-TF4B-8WQ1”. The fingerprint is long-lived and displayed; an
// attacker could search offline for a matching vault key. 2^80 attempts are too many for
// that (review M4; 60 bits would be reachable with a lot of computing power).
func Fingerprint(keyID string) string {
	raw, err := hex.DecodeString(keyID)
	if err != nil {
		return "?"
	}
	return groupBase32(raw, 16, 4)
}

func groupBase32(raw []byte, chars, group int) string {
	var b strings.Builder
	var acc, bits uint
	n := 0
	for _, c := range raw {
		acc = acc<<8 | uint(c)
		bits += 8
		for bits >= 5 && n < chars {
			bits -= 5
			if n > 0 && n%group == 0 {
				b.WriteByte('-')
			}
			b.WriteByte(crockford[(acc>>bits)&31])
			n++
		}
	}
	return b.String()
}

func (u *Unlocked) Fingerprint() string { return Fingerprint(u.keys.keyID) }

// BoundFingerprint returns the fingerprint of the vault this device is bound to,
// without unlocking (from the local state).
func (v *Vault) BoundFingerprint() (string, error) {
	b, err := v.State.bound()
	if err != nil || b == nil {
		return "", err
	}
	return Fingerprint(b.KeyID), nil
}

// Bind binds this device to the unlocked vault. Only after the fingerprint was confirmed.
// If the device is already bound (rebind after rotation), it must be the same vault and the
// counter must not decrease: a rebind is no way to substitute a different or older vault.
func (u *Unlocked) Bind() error {
	m, err := u.v.readManifest()
	if err != nil {
		return err
	}
	if m.VaultID != u.vaultID {
		return ErrVaultMismatch
	}
	if err := u.verifyMAC(m); err != nil {
		return err
	}
	if b, err := u.v.State.bound(); err != nil {
		return err
	} else if b != nil {
		if b.VaultID != m.VaultID {
			return ErrVaultMismatch
		}
		if m.Counter < b.Counter {
			return ErrRollback
		}
	}
	return u.v.State.bind(binding{VaultID: m.VaultID, KeyID: u.keys.keyID, Counter: m.Counter})
}

// --- Pairing

type PairingRequest struct {
	Format    int    `json:"format"`
	ID        string `json:"id"`
	DeviceID  string `json:"device_id"`
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"`
	Created   string `json:"created"`
}

// PairingCode binds all fields of the request: 12 characters (60 bits), e.g. “ABCD-EFGH-JKMN”.
// Shorter would be dangerous, because an attacker can vary the name and ID freely.
func PairingCode(r PairingRequest) string {
	sum := sha256.Sum256(ssh.Marshal(struct {
		Magic     string
		Format    uint32
		ID        string
		DeviceID  string
		Name      string
		PublicKey []byte
	}{"sshvault-pairing", uint32(r.Format), r.ID, r.DeviceID, r.Name, r.PublicKey}))
	return groupBase32(sum[:], 12, 4)
}

func (v *Vault) pairingPath(id string) string {
	return filepath.Join(v.Dir, pairingDirName, id+".json")
}

// WritePairingRequest creates the request of this (not yet bound) device.
func (v *Vault) WritePairingRequest() (PairingRequest, error) {
	if b, err := v.State.bound(); err != nil {
		return PairingRequest{}, err
	} else if b != nil {
		return PairingRequest{}, ErrAlreadyBound
	}
	if _, err := v.readManifest(); err != nil {
		return PairingRequest{}, err
	}
	r := PairingRequest{
		Format: formatVersion, ID: newID(), DeviceID: v.Device.ID, Name: v.Device.Name,
		PublicKey: v.Device.PublicKey, Created: now(),
	}
	if err := r.validate(time.Now()); err != nil {
		return PairingRequest{}, err
	}
	raw, err := jsonIndent(r)
	if err != nil {
		return PairingRequest{}, err
	}
	return r, writeFileAtomic(v.pairingPath(r.ID), raw)
}

// RemovePairingRequest removes this device's own request (e.g. after cancelling).
func (v *Vault) RemovePairingRequest(id string) {
	if uuidPattern.MatchString(id) {
		os.Remove(v.pairingPath(id))
	}
}

// errPairingExpired marks a pairing request that is too old (or from the future);
// PairingRequests deletes such requests.
var errPairingExpired = errors.New("expired")

func (r PairingRequest) validate(now time.Time) error {
	if r.Format != formatVersion || !uuidPattern.MatchString(r.ID) || !uuidPattern.MatchString(r.DeviceID) {
		return errors.New("invalid format, ID or device ID")
	}
	if r.Name == "" || printable(r.Name) != r.Name || len(r.Name) > 100 {
		return errors.New("device name empty, too long or containing control characters")
	}
	if _, err := ecdhP256().NewPublicKey(r.PublicKey); err != nil {
		return fmt.Errorf("invalid public key: %v", err)
	}
	created, err := time.Parse(time.RFC3339, r.Created)
	if err != nil {
		return fmt.Errorf("timestamp: %v", err)
	}
	if now.Sub(created) > pairingTTL || created.Sub(now) > time.Minute {
		return fmt.Errorf("%w (older than %v) or from the future", errPairingExpired, pairingTTL)
	}
	return nil
}

// PairingRequests returns valid, unexpired requests. Invalid ones are reported,
// expired ones deleted.
func (v *Vault) PairingRequests() ([]PairingRequest, []error) {
	files, err := filepath.Glob(filepath.Join(v.Dir, pairingDirName, "*.json"))
	if err != nil {
		return nil, []error{err}
	}
	var reqs []PairingRequest
	var problems []error
	for _, f := range files {
		raw, err := readFile(f)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		var r PairingRequest
		if err := decodeStrict(raw, &r); err != nil {
			problems = append(problems, fmt.Errorf("%s: %v", filepath.Base(f), err))
			continue
		}
		if err := r.validate(time.Now()); err != nil {
			problems = append(problems, fmt.Errorf("%s: %v", filepath.Base(f), err))
			if errors.Is(err, errPairingExpired) {
				os.Remove(f)
			}
			continue
		}
		if filepath.Base(f) != r.ID+".json" {
			problems = append(problems, fmt.Errorf("%s: file name does not match the ID", filepath.Base(f)))
			continue
		}
		reqs = append(reqs, r)
	}
	return reqs, problems
}

// ApprovePairing wraps the vault key for the device from the request and registers it.
// Call only after the pairing code was confirmed.
func (u *Unlocked) ApprovePairing(r PairingRequest) error {
	if err := r.validate(time.Now()); err != nil {
		return fmt.Errorf("sshvault: pairing request: %w", err)
	}
	m, err := u.load()
	if err != nil {
		return err
	}
	for _, d := range m.Devices {
		if d.ID == r.DeviceID || string(d.PublicKey) == string(r.PublicKey) {
			return fmt.Errorf("sshvault: device %q is already registered", d.Name)
		}
	}
	wrapped, err := u.v.Enclave.Wrap(r.PublicKey, u.vaultKey)
	if err != nil {
		return err
	}
	m.Devices = append(m.Devices, DeviceRecord{
		ID: r.DeviceID, Name: r.Name, PublicKey: r.PublicKey, WrappedKey: wrapped, Added: now(),
	})
	if err := u.commit(m); err != nil {
		return err
	}
	os.Remove(u.v.pairingPath(r.ID))
	return nil
}

// ErrNoApproval: WaitForDevice gave up.
var ErrNoApproval = errors.New("sshvault: no approval within the waiting time")

// WaitForDevice waits until this device is in the manifest (its pairing request was approved on
// another Mac), for at most timeout. It looks every poll and asks iCloud for the current
// manifest first and then every fetchEvery: a Mac that only read its local copy did not see an
// approval until the file was opened by hand (DESIGN.md, "Pairing in variant B").
func (v *Vault) WaitForDevice(ctx context.Context, timeout, poll, fetchEvery time.Duration) error {
	deadline := time.Now().Add(timeout)
	var fetched time.Time
	for {
		if v.Fetch != nil && time.Since(fetched) >= fetchEvery {
			v.Fetch(v.manifestPath())
			fetched = time.Now()
		}
		ok, err := v.HasDevice()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return ErrNoApproval
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// HasDevice checks (without unlocking) whether this device is listed in the manifest: for
// waiting on the approval. Not authenticated; the check follows with Inspect and Fingerprint.
func (v *Vault) HasDevice() (bool, error) {
	m, err := v.readManifest()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(m.Devices, func(d DeviceRecord) bool {
		return d.ID == v.Device.ID && string(d.PublicKey) == string(v.Device.PublicKey)
	}), nil
}

// --- Listing and removing devices

func (u *Unlocked) Devices() ([]DeviceRecord, error) {
	m, err := u.load()
	if err != nil {
		return nil, err
	}
	return m.Devices, nil
}

// HasRecovery reports whether recovery is set up (verified manifest).
func (u *Unlocked) HasRecovery() (bool, error) {
	m, err := u.load()
	return m.Recovery != nil, err
}

// RemoveDevice removes another device. It still knows the vault key afterwards if it has
// already unwrapped or copied it: against a stolen device only Rotate helps.
func (u *Unlocked) RemoveDevice(nameOrID string) (DeviceRecord, error) {
	m, err := u.load()
	if err != nil {
		return DeviceRecord{}, err
	}
	i := slices.IndexFunc(m.Devices, func(d DeviceRecord) bool { return d.ID == nameOrID })
	if i < 0 {
		var matches []int
		for j, d := range m.Devices {
			if d.Name == nameOrID {
				matches = append(matches, j)
			}
		}
		switch len(matches) {
		case 0:
			return DeviceRecord{}, fmt.Errorf("%w: %s", ErrNotFound, nameOrID)
		case 1:
			i = matches[0]
		default:
			return DeviceRecord{}, fmt.Errorf("sshvault: multiple devices are named %q; remove by ID (sshvault status)", nameOrID)
		}
	}
	d := m.Devices[i]
	if d.ID == u.v.Device.ID {
		return DeviceRecord{}, errors.New("sshvault: this device cannot remove itself (do it from another device)")
	}
	m.Devices = slices.Delete(m.Devices, i, i+1)
	return d, u.commit(m)
}

// --- Rotation

// Rotate creates a new vault key, re-encrypts all entries (under new IDs) and wraps the
// key for all registered devices. With newRecoveryPass the vault gets a NEW recovery; the
// old passphrase is no longer valid (otherwise it would open old, rolled-back manifests
// with the compromised key). Without it, recovery is dropped.
//
// Beforehand the old state is backed up locally (state directory/backups/rotate-…): if a
// device with an older iCloud copy writes the old manifest back, the entries are not lost.
// Order: backup, new files, manifest, delete old files.
// Other devices must then confirm the new fingerprint (rebind). Returns it.
func (u *Unlocked) Rotate(newRecoveryPass []byte) (string, error) {
	m, err := u.load()
	if err != nil {
		return "", err
	}
	if err := u.backup(m); err != nil {
		return "", fmt.Errorf("sshvault: backup before rotation: %w", err)
	}

	newKey := randomBytes(vaultKeySize)
	newKeys, err := deriveKeys(newKey, u.vaultID)
	if err != nil {
		clear(newKey)
		return "", err
	}
	fail := func(err error, written []string) (string, error) {
		for _, p := range written {
			os.Remove(p)
		}
		clear(newKey)
		newKeys.clear()
		return "", err
	}

	newEntries := map[string]string{}
	var written, oldFiles []string
	for id, hash := range m.Entries {
		e, err := u.v.readEntry(id, hash)
		if err != nil {
			return fail(err, written)
		}
		plaintext, info, err := u.decryptPlain(e)
		if err != nil {
			return fail(err, written)
		}
		n := e
		n.ID = newID()
		n.Nonce, n.Ciphertext, err = seal(newKeys.entry, entryAAD(u.vaultID, n.ID, n.Format, info.PublicKey), plaintext)
		clear(plaintext)
		if err != nil {
			return fail(err, written)
		}
		raw, err := jsonIndent(n)
		if err != nil {
			return fail(err, written)
		}
		if err := writeFileAtomic(u.v.entryPath(n.ID), raw); err != nil {
			return fail(err, written)
		}
		written = append(written, u.v.entryPath(n.ID))
		oldFiles = append(oldFiles, u.v.entryPath(id))
		newEntries[n.ID] = fileHash(raw)
	}

	devices := make([]DeviceRecord, len(m.Devices))
	for i, d := range m.Devices {
		wrapped, err := u.v.Enclave.Wrap(d.PublicKey, newKey)
		if err != nil {
			return fail(err, written)
		}
		d.WrappedKey = wrapped
		devices[i] = d
	}
	var recovery *RecoveryRecord
	if newRecoveryPass != nil {
		if recovery, err = wrapRecovery(newKey, newRecoveryPass, u.vaultID); err != nil {
			return fail(err, written)
		}
	}

	m.Entries, m.Devices, m.Recovery = newEntries, devices, recovery
	m.Counter++
	if err := u.v.writeManifest(m, newKeys.mac); err != nil {
		return fail(err, written)
	}
	// From here on the new vault applies.
	u.keys.clear()
	clear(u.vaultKey)
	u.keys, u.vaultKey = newKeys, newKey
	if err := u.v.State.bind(binding{VaultID: m.VaultID, KeyID: newKeys.keyID, Counter: m.Counter}); err != nil {
		return "", err
	}
	for _, p := range oldFiles {
		os.Remove(p)
	}
	return u.Fingerprint(), nil
}

// backup copies the manifest and entries to a local directory (not iCloud). The files are
// encrypted as in the vault; copying them back and rebinding restores the old state.
func (u *Unlocked) backup(m Manifest) error {
	dir := filepath.Join(filepath.Dir(u.v.State.path), "backups",
		fmt.Sprintf("rotate-%s-%d", time.Now().UTC().Format("20060102T150405Z"), m.Counter))
	raw, err := readFile(u.v.manifestPath())
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, manifestName), raw); err != nil {
		return err
	}
	for id := range m.Entries {
		raw, err := readFile(u.v.entryPath(id))
		if err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(dir, keysDirName, id+".json"), raw); err != nil {
			return err
		}
	}
	return nil
}

// Status summarizes the manifest without unlocking (not authenticated, display only).
type Status struct {
	VaultID  string
	Counter  uint64
	Devices  []DeviceRecord
	Recovery bool
	Entries  int
}

func (v *Vault) Status() (Status, error) {
	m, err := v.readManifest()
	if err != nil {
		return Status{}, err
	}
	for i := range m.Devices { // from iCloud, unverified: not raw to the terminal
		m.Devices[i].Name = printable(m.Devices[i].Name)
		m.Devices[i].Added = printable(m.Devices[i].Added)
		m.Devices[i].ID = printable(m.Devices[i].ID)
	}
	return Status{VaultID: m.VaultID, Counter: m.Counter, Devices: m.Devices, Recovery: m.Recovery != nil, Entries: len(m.Entries)}, nil
}
