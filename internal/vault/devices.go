package vault

import (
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

// Geräte (DESIGN.md, „Gerätekopplung“): Kopplung mit zwei Prüfungen, Entfernen, Rotation.
//
//  1. Neues Gerät legt pairing/<id>.json an und zeigt den Prüfcode der Anfrage.
//  2. Altes Gerät zeigt denselben Code, der Nutzer vergleicht und bestätigt; das alte Gerät
//     verpackt den Vault Key für das neue und zeigt den Tresor-Fingerprint.
//  3. Neues Gerät entsperrt ohne Bindung (Inspect), zeigt den Fingerprint, der Nutzer
//     vergleicht, erst dann bindet es sich (Bind).

const (
	pairingDirName = "pairing"
	pairingTTL     = 15 * time.Minute
)

func ecdhP256() ecdh.Curve { return ecdh.P256() }

// Fingerprint zeigt eine Key-ID vergleichbar: 16 Zeichen Crockford-Base32 (80 Bit), z. B.
// „7K2Q-DM9X-TF4B-8WQ1“. Der Fingerprint ist langlebig und wird angezeigt; ein Angreifer
// könnte offline nach einem passenden Vault Key suchen. 2^80 Versuche sind dafür zu viele
// (Review M4; 60 Bit wären mit viel Rechenleistung erreichbar).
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

// BoundFingerprint liefert den Fingerprint des Tresors, an den dieses Gerät gebunden ist,
// ohne zu entsperren (aus dem lokalen Zustand).
func (v *Vault) BoundFingerprint() (string, error) {
	b, err := v.State.bound()
	if err != nil || b == nil {
		return "", err
	}
	return Fingerprint(b.KeyID), nil
}

// Bind bindet dieses Gerät an den entsperrten Tresor. Nur nach bestätigtem Fingerprint.
// Ist das Gerät schon gebunden (rebind nach Rotation), muss es derselbe Tresor sein und der
// Zähler darf nicht sinken: Ein rebind ist kein Weg, einen anderen oder älteren Tresor
// unterzuschieben.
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

// --- Kopplung

type PairingRequest struct {
	Format    int    `json:"format"`
	ID        string `json:"id"`
	DeviceID  string `json:"device_id"`
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"`
	Created   string `json:"created"`
}

// PairingCode bindet alle Felder der Anfrage: 12 Zeichen (60 Bit), z. B. „ABCD-EFGH-JKMN“.
// Kürzer wäre gefährlich, weil ein Angreifer Name und ID frei variieren kann.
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

// WritePairingRequest legt die Anfrage dieses (noch ungebundenen) Geräts an.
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

// RemovePairingRequest entfernt eine eigene Anfrage (z. B. nach Abbruch).
func (v *Vault) RemovePairingRequest(id string) {
	if uuidPattern.MatchString(id) {
		os.Remove(v.pairingPath(id))
	}
}

func (r PairingRequest) validate(now time.Time) error {
	if r.Format != formatVersion || !uuidPattern.MatchString(r.ID) || !uuidPattern.MatchString(r.DeviceID) {
		return errors.New("Format, ID oder Geräte-ID ungültig")
	}
	if r.Name == "" || printable(r.Name) != r.Name || len(r.Name) > 100 {
		return errors.New("Gerätename leer, zu lang oder mit Steuerzeichen")
	}
	if _, err := ecdhP256().NewPublicKey(r.PublicKey); err != nil {
		return fmt.Errorf("öffentlicher Schlüssel ungültig: %v", err)
	}
	created, err := time.Parse(time.RFC3339, r.Created)
	if err != nil {
		return fmt.Errorf("Zeitstempel: %v", err)
	}
	if now.Sub(created) > pairingTTL || created.Sub(now) > time.Minute {
		return fmt.Errorf("abgelaufen (älter als %v) oder aus der Zukunft", pairingTTL)
	}
	return nil
}

// PairingRequests liefert gültige, nicht abgelaufene Anfragen. Ungültige werden gemeldet,
// abgelaufene gelöscht.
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
			if strings.Contains(err.Error(), "abgelaufen") {
				os.Remove(f)
			}
			continue
		}
		if filepath.Base(f) != r.ID+".json" {
			problems = append(problems, fmt.Errorf("%s: Dateiname passt nicht zur ID", filepath.Base(f)))
			continue
		}
		reqs = append(reqs, r)
	}
	return reqs, problems
}

// ApprovePairing verpackt den Vault Key für das Gerät aus der Anfrage und trägt es ein.
// Nur nach bestätigtem Prüfcode aufrufen.
func (u *Unlocked) ApprovePairing(r PairingRequest) error {
	if err := r.validate(time.Now()); err != nil {
		return fmt.Errorf("sshvault: Kopplungsanfrage: %w", err)
	}
	m, err := u.load()
	if err != nil {
		return err
	}
	for _, d := range m.Devices {
		if d.ID == r.DeviceID || string(d.PublicKey) == string(r.PublicKey) {
			return fmt.Errorf("sshvault: Gerät %q ist schon eingetragen", d.Name)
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

// HasDevice prüft (ohne Entsperren), ob dieses Gerät im Manifest steht: für das Warten auf
// die Freigabe. Nicht authentisiert; die Prüfung folgt mit Inspect und Fingerprint.
func (v *Vault) HasDevice() (bool, error) {
	m, err := v.readManifest()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(m.Devices, func(d DeviceRecord) bool {
		return d.ID == v.Device.ID && string(d.PublicKey) == string(v.Device.PublicKey)
	}), nil
}

// --- Geräte anzeigen und entfernen

func (u *Unlocked) Devices() ([]DeviceRecord, error) {
	m, err := u.load()
	if err != nil {
		return nil, err
	}
	return m.Devices, nil
}

// HasRecovery meldet, ob eine Recovery eingerichtet ist (geprüftes Manifest).
func (u *Unlocked) HasRecovery() (bool, error) {
	m, err := u.load()
	return m.Recovery != nil, err
}

// RemoveDevice entfernt ein anderes Gerät. Es kennt den Vault Key danach weiterhin, falls es
// ihn schon entpackt oder kopiert hat: gegen ein gestohlenes Gerät hilft nur Rotate.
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
			return DeviceRecord{}, fmt.Errorf("sshvault: mehrere Geräte heißen %q; mit der ID entfernen (sshvault status)", nameOrID)
		}
	}
	d := m.Devices[i]
	if d.ID == u.v.Device.ID {
		return DeviceRecord{}, errors.New("sshvault: das eigene Gerät lässt sich nicht entfernen (von einem anderen Gerät aus tun)")
	}
	m.Devices = slices.Delete(m.Devices, i, i+1)
	return d, u.commit(m)
}

// --- Rotation

// Rotate erzeugt einen neuen Vault Key, verschlüsselt alle Einträge neu (unter neuen IDs)
// und verpackt den Key für alle eingetragenen Geräte. Mit newRecoveryPass bekommt der Tresor
// eine NEUE Recovery; die alte Passphrase gilt nicht mehr (sie würde sonst alte, zurück-
// gespielte Manifeste mit dem kompromittierten Key öffnen). Ohne entfällt die Recovery.
//
// Vorher wird der alte Stand lokal gesichert (state-Ordner/backups/rotate-…): Schreibt ein
// Gerät mit älterer iCloud-Kopie das alte Manifest zurück, sind die Einträge nicht verloren.
// Reihenfolge: Sicherung, neue Dateien, Manifest, alte Dateien löschen.
// Andere Geräte müssen danach den neuen Fingerprint bestätigen (rebind). Liefert ihn.
func (u *Unlocked) Rotate(newRecoveryPass []byte) (string, error) {
	m, err := u.load()
	if err != nil {
		return "", err
	}
	if err := u.backup(m); err != nil {
		return "", fmt.Errorf("sshvault: Sicherung vor der Rotation: %w", err)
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
	// Ab hier gilt der neue Tresor.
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

// backup kopiert Manifest und Einträge in einen lokalen Ordner (nicht iCloud). Die Dateien
// sind verschlüsselt wie im Tresor; zurückkopieren und rebind stellt den alten Stand her.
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

// Status fasst das Manifest zusammen, ohne zu entsperren (nicht authentisiert, nur Anzeige).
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
	for i := range m.Devices { // aus iCloud, ungeprüft: nicht roh ins Terminal
		m.Devices[i].Name = printable(m.Devices[i].Name)
		m.Devices[i].Added = printable(m.Devices[i].Added)
		m.Devices[i].ID = printable(m.Devices[i].ID)
	}
	return Status{VaultID: m.VaultID, Counter: m.Counter, Devices: m.Devices, Recovery: m.Recovery != nil, Entries: len(m.Entries)}, nil
}
