// Package vault implementiert den Tresor in iCloud Drive (DESIGN.md, „Kryptografie &
// Schlüsselhierarchie“ und „Dateiformat“).
//
//	<Dir>/manifest.json      Tresor-ID, Zähler, Geräte mit verpacktem Vault Key,
//	                         Hash jeder Eintragsdatei, HMAC über alles
//	<Dir>/keys/<id>.json     Name, Kommentar, öffentlicher Schlüssel, Nonce, Chiffrat
//
// Was ohne Entsperren lesbar ist (List), ist nicht authentisiert: Es dient nur dem Anzeigen
// öffentlicher Schlüssel. Alles, was zu einer Signatur führt, geht über Unlock und prüft
// HMAC, Zähler, Tresor-Bindung, Datei-Hash und AEAD.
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
	ErrNotInitialized = errors.New("sshvault: kein Tresor in diesem Ordner (sshvault init)")
	ErrExists         = errors.New("sshvault: in diesem Ordner gibt es schon einen Tresor")
	ErrTampered       = errors.New("sshvault: Tresor manipuliert oder beschädigt")
	ErrRollback       = errors.New("sshvault: Manifest ist älter als zuletzt gesehen, wurde es zurückgespielt?")
	ErrVaultMismatch  = errors.New("sshvault: Tresor oder Vault Key passen nicht zur Bindung dieses Geräts. Wurde auf einem anderen Mac rotiert: sshvault rebind und den Fingerprint dort vergleichen; sonst nicht neu binden")
	ErrUnknownDevice  = errors.New("sshvault: dieses Gerät ist im Tresor nicht eingetragen")
	ErrNotFound       = errors.New("sshvault: Eintrag nicht gefunden")
	ErrDuplicate      = errors.New("sshvault: Name oder Schlüssel ist schon im Tresor")
	ErrEvicted        = errors.New("sshvault: Datei ist von iCloud ausgelagert (herunterladen: brctl download <Pfad>)")
	ErrNotBound       = errors.New("sshvault: dieses Gerät ist an keinen Tresor gebunden (sshvault init, später pair/recover)")
	ErrAlreadyBound   = errors.New("sshvault: dieses Gerät ist schon an einen Tresor gebunden; neu anlegen nur mit --replace")
)

func tampered(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrTampered}, args...)...)
}

// Enclave verpackt und entpackt den Vault Key. Im Betrieb der Swift-Helfer mit der
// Secure Enclave (internal/enclave), in Tests ein Double.
type Enclave interface {
	// Wrap verpackt für einen öffentlichen Geräteschlüssel (X9.63, 65 Byte).
	Wrap(devicePublicKey, plaintext []byte) ([]byte, error)
	// Unwrap entpackt mit dem Geräteschlüssel dieses Macs; kann Touch ID auslösen.
	Unwrap(blob []byte, reason string) ([]byte, error)
}

// Device ist dieser Mac.
type Device struct {
	ID        string
	Name      string
	PublicKey []byte
}

// Manifest ist manifest.json. Feldreihenfolge und Typen bestimmen die kanonische Form für den MAC.
type Manifest struct {
	Format  int               `json:"format"`
	VaultID string            `json:"vault_id"`
	Counter uint64            `json:"counter"`
	Devices []DeviceRecord    `json:"devices"`
	Entries map[string]string `json:"entries"` // Eintrags-ID → SHA-256 der Eintragsdatei
	// Recovery ist optional (omitempty): Manifeste ohne Recovery behalten ihre kanonische Form.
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
	Format     int    `json:"format"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Comment    string `json:"comment"`
	PublicKey  string `json:"public_key"` // authorized_keys-Zeile ohne Kommentar
	Created    string `json:"created"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Info beschreibt einen Eintrag ohne Geheimnisse.
type Info struct {
	ID        string
	Name      string
	Comment   string
	PublicKey ssh.PublicKey
	Created   string
}

type Vault struct {
	Dir     string
	State   *State
	Enclave Enclave
	Device  Device
}

func (v *Vault) manifestPath() string       { return filepath.Join(v.Dir, manifestName) }
func (v *Vault) entryPath(id string) string { return filepath.Join(v.Dir, keysDirName, id+".json") }

// readManifest liest manifest.json ohne Prüfung des MAC.
func (v *Vault) readManifest() (Manifest, error) {
	var m Manifest
	raw, err := readFile(v.manifestPath())
	if errors.Is(err, os.ErrNotExist) {
		if b, berr := v.State.bound(); berr == nil && b != nil {
			return m, tampered("manifest.json fehlt, das Gerät ist aber an Tresor %s gebunden", b.VaultID)
		}
		return m, ErrNotInitialized
	}
	if err != nil {
		return m, err
	}
	if err := decodeStrict(raw, &m); err != nil {
		return m, tampered("manifest.json: %v", err)
	}
	if m.Format != formatVersion {
		return m, fmt.Errorf("sshvault: Tresor-Format %d wird nicht unterstützt", m.Format)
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

// Init legt einen neuen Tresor mit diesem Gerät an und bindet das Gerät daran. Ist das
// Gerät schon gebunden, nur mit replaceBinding: Sonst würde ein gelöschtes Manifest
// unbemerkt durch einen neuen Tresor ersetzt.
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
		return errors.New("sshvault: Gerät ohne Schlüssel oder ID")
	}
	vaultKey := randomBytes(vaultKeySize)
	defer clear(vaultKey)
	wrapped, err := v.Enclave.Wrap(v.Device.PublicKey, vaultKey)
	if err != nil {
		return fmt.Errorf("sshvault: Vault Key verpacken: %w", err)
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

// List liest die öffentlichen Teile der Einträge aus dem Manifest, ohne zu entsperren.
// Nicht authentisiert; prüft nur, dass die Dateien zu den Hashes im Manifest passen.
// Fehlerhafte Einträge fehlen in der Liste und stehen im Fehler (errors.Join); die
// übrigen bleiben nutzbar, z. B. wenn iCloud das Manifest vor der Eintragsdatei liefert.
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
		return e, tampered("ungültige Eintrags-ID %q", id)
	}
	raw, err := readFile(v.entryPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return e, tampered("Eintrag %s fehlt", id)
	}
	if err != nil {
		return e, err
	}
	if fileHash(raw) != hash {
		return e, tampered("Eintrag %s wurde verändert", id)
	}
	if err := decodeStrict(raw, &e); err != nil {
		return e, tampered("Eintrag %s: %v", id, err)
	}
	if e.ID != id || e.Format != formatVersion {
		return e, tampered("Eintrag %s gehört nicht an diese Stelle", id)
	}
	return e, nil
}

func (e entryFile) info() (Info, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.PublicKey))
	if err != nil {
		return Info{}, tampered("Eintrag %s: öffentlicher Schlüssel: %v", e.ID, err)
	}
	return Info{ID: e.ID, Name: printable(e.Name), Comment: printable(e.Comment), PublicKey: pub, Created: e.Created}, nil
}

// printable ersetzt Steuerzeichen: Namen und Kommentare stammen aus iCloud und landen im
// Terminal (sshvault list, ssh-add -L) und später im Freigabedialog.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}

// Unlock entpackt den Vault Key über die Secure Enclave und prüft das Manifest, die
// Bindung an Tresor-ID und Key-ID und den Zähler.
func (v *Vault) Unlock(reason string) (*Unlocked, error) {
	return v.unlock(reason, true)
}

// Inspect entsperrt wie Unlock, aber ohne Bindung: für die Kopplung und nach einer Rotation.
// Der Aufrufer muss den Fingerprint vom Nutzer bestätigen lassen, bevor er Bind aufruft –
// sonst könnte ein Angreifer mit iCloud-Zugriff einen eigenen Tresor unterschieben.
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
			// Kein Vertrauen beim ersten Kontakt: Ein Angreifer mit Schreibzugriff auf iCloud
			// kann für den öffentlichen Geräteschlüssel einen eigenen Tresor bauen. Gebunden
			// wird nur ausdrücklich (init, pair, rebind, recover).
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
		return nil, fmt.Errorf("sshvault: Vault Key entpacken: %w", err)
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

// newUnlocked übernimmt vaultKey (wird bei Close überschrieben) und prüft den MAC von m.
func (v *Vault) newUnlocked(vaultKey []byte, m Manifest) (*Unlocked, error) {
	if len(vaultKey) != vaultKeySize {
		clear(vaultKey)
		return nil, tampered("Vault Key hat %d Byte", len(vaultKey))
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

// Unlocked hält Vault Key und abgeleitete Schlüssel im Speicher. Jede Operation liest und
// prüft das Manifest neu, weil iCloud es jederzeit ändern kann.
type Unlocked struct {
	v        *Vault
	vaultID  string
	keys     derivedKeys
	vaultKey []byte // für Kopplung, Recovery und Rotation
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
		return tampered("HMAC des Manifests stimmt nicht")
	}
	return nil
}

// load liest das Manifest und prüft MAC, Tresor-ID und Zähler.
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

// commit schreibt ein geändertes Manifest mit erhöhtem Zähler.
func (u *Unlocked) commit(m Manifest) error {
	m.Counter++
	if err := u.v.writeManifest(m, u.keys.mac); err != nil {
		return err
	}
	return u.v.State.observe(m.VaultID, m.Counter)
}

// List wie Vault.List, aber aus dem geprüften Manifest (HMAC, Zähler).
func (u *Unlocked) List() ([]Info, error) {
	m, err := u.load()
	if err != nil {
		return nil, err
	}
	return u.v.listFrom(m)
}

// Import verschlüsselt einen privaten Schlüssel in den Tresor.
func (u *Unlocked) Import(key crypto.PrivateKey, name, comment string) (Info, error) {
	name = strings.TrimSpace(name)
	if name == "" || printable(name) != name {
		return Info{}, errors.New("sshvault: Name fehlt oder enthält Steuerzeichen")
	}
	comment = printable(comment)
	signer, release, err := newSigner(key)
	if err != nil {
		return Info{}, err
	}
	release = func() {} // der Aufrufer besitzt key; hier nichts überschreiben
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
	}
	e.Nonce, e.Ciphertext, err = seal(u.keys.entry, entryAAD(u.vaultID, e.ID, e.Format, pub), plaintext)
	if err != nil {
		return Info{}, err
	}
	raw, err := jsonIndent(e)
	if err != nil {
		return Info{}, err
	}
	// Erst die Eintragsdatei, dann das Manifest: bricht es dazwischen ab, bleibt nur eine
	// verwaiste Datei, die Verify meldet.
	if err := writeFileAtomic(u.v.entryPath(e.ID), raw); err != nil {
		return Info{}, err
	}
	m.Entries[e.ID] = fileHash(raw)
	if err := u.commit(m); err != nil {
		return Info{}, err
	}
	return e.info()
}

// Remove entfernt einen Eintrag nach Name oder ID.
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
				// Kaputter Eintrag: per ID trotzdem entfernbar.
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

// Signer entschlüsselt einen Eintrag. release überschreibt den Klartext, soweit möglich.
func (u *Unlocked) Signer(id string) (ssh.Signer, func(), error) {
	signer, _, release, err := u.signerWithInfo(id)
	return signer, release, err
}

// signerWithInfo liefert zusätzlich die geprüften Metadaten des Eintrags.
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

// decryptPlain liefert den privaten Schlüssel im OpenSSH-Format; der Aufrufer überschreibt ihn.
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
		return nil, nil, tampered("Eintrag %s: %v", e.ID, err)
	}
	signer, release, err := newSigner(key)
	if err != nil {
		return nil, nil, err
	}
	if string(signer.PublicKey().Marshal()) != string(info.PublicKey.Marshal()) {
		release()
		return nil, nil, tampered("Eintrag %s: privater und öffentlicher Schlüssel passen nicht", e.ID)
	}
	return signer, release, nil
}

// Verify entschlüsselt jeden Eintrag und meldet Dateien in keys/, die das Manifest nicht kennt.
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
			continue // ausgelagerter Eintrag, fällt beim Lesen auf
		}
		if _, known := m.Entries[id]; !isJSON || !known {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		return infos, tampered("unbekannte Dateien in keys/: %s", strings.Join(unknown, ", "))
	}
	return infos, nil
}

func sortInfos(infos []Info) {
	slices.SortFunc(infos, func(a, b Info) int { return strings.Compare(a.Name, b.Name) })
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }
