package vault

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeEnclave ersetzt die Secure Enclave in Tests: verpackt mit AES-GCM unter einem
// aus dem öffentlichen Geräteschlüssel abgeleiteten Schlüssel. Nur Testdouble, nicht sicher.
type fakeEnclave struct {
	pub        []byte
	unwraps    int
	deny       error
	lastReason string
}

func newFakeEnclave() *fakeEnclave {
	pub := make([]byte, 65)
	rand.Read(pub)
	return &fakeEnclave{pub: pub}
}

func fakeAEAD(pub []byte) cipher.AEAD {
	k := sha256.Sum256(append([]byte("fake-enclave"), pub...))
	b, _ := aes.NewCipher(k[:])
	a, _ := cipher.NewGCM(b)
	return a
}

func (f *fakeEnclave) Wrap(pub, plaintext []byte) ([]byte, error) {
	a := fakeAEAD(pub)
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plaintext, nil), nil
}

func (f *fakeEnclave) Unwrap(blob []byte, reason string) ([]byte, error) {
	f.unwraps++
	f.lastReason = reason
	if f.deny != nil {
		return nil, f.deny
	}
	a := fakeAEAD(f.pub)
	if len(blob) < a.NonceSize() {
		return nil, errors.New("blob zu kurz")
	}
	return a.Open(nil, blob[:a.NonceSize()], blob[a.NonceSize():], nil)
}

type fixture struct {
	t       *testing.T
	dir     string
	enclave *fakeEnclave
	vault   *Vault
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	enc := newFakeEnclave()
	f := &fixture{
		t:       t,
		dir:     filepath.Join(base, "icloud", "sshvault"),
		enclave: enc,
	}
	f.vault = &Vault{
		Dir:     f.dir,
		State:   OpenState(filepath.Join(base, "local", "state.json")),
		Enclave: enc,
		Device:  Device{ID: "dev-1", Name: "Testmac", PublicKey: enc.pub},
	}
	if err := f.vault.Init(false); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) unlock() *Unlocked {
	f.t.Helper()
	u, err := f.vault.Unlock("test")
	if err != nil {
		f.t.Fatalf("Unlock: %v", err)
	}
	return u
}

func (f *fixture) importKey(name string, key crypto.PrivateKey) Info {
	f.t.Helper()
	u := f.unlock()
	defer u.Close()
	info, err := u.Import(key, name, name+"@test")
	if err != nil {
		f.t.Fatalf("Import %s: %v", name, err)
	}
	return info
}

func (f *fixture) path(parts ...string) string {
	return filepath.Join(append([]string{f.dir}, parts...)...)
}

func (f *fixture) entryPath(info Info) string { return f.path("keys", info.ID+".json") }

func (f *fixture) editJSON(path string, edit func(map[string]any)) {
	f.t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		f.t.Fatal(err)
	}
	edit(m)
	out, _ := json.Marshal(m)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) expectVerify(want error) {
	f.t.Helper()
	u, err := f.vault.Unlock("test")
	if err == nil {
		_, err = u.Verify()
		u.Close()
	}
	if !errors.Is(err, want) {
		f.t.Fatalf("erwartet %v, bekam %v", want, err)
	}
}

func genKeys(t *testing.T) map[string]crypto.PrivateKey {
	t.Helper()
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]crypto.PrivateKey{"ed25519": ed, "ecdsa": ec, "rsa": r}
}

// --- Grundfunktionen

func TestInitCreatesManifestAndRefusesSecondInit(t *testing.T) {
	f := newFixture(t)
	if _, err := os.Stat(f.path("manifest.json")); err != nil {
		t.Fatal(err)
	}
	if err := f.vault.Init(false); !errors.Is(err, ErrExists) {
		t.Fatalf("zweites Init: %v, erwartet ErrExists", err)
	}
	raw, _ := os.ReadFile(f.path("manifest.json"))
	if strings.Contains(string(raw), "vault_key") {
		t.Fatal("Manifest darf keinen Klartext-Vault-Key enthalten")
	}
}

func TestImportSignRoundTrip(t *testing.T) {
	f := newFixture(t)
	for name, key := range genKeys(t) {
		info := f.importKey(name, key)

		u := f.unlock()
		signer, release, err := u.Signer(info.ID)
		if err != nil {
			t.Fatalf("%s: Signer: %v", name, err)
		}
		data := []byte("challenge")
		sig, err := signer.Sign(rand.Reader, data)
		if err != nil {
			t.Fatal(err)
		}
		if err := info.PublicKey.Verify(data, sig); err != nil {
			t.Errorf("%s: Signatur passt nicht zum gelisteten öffentlichen Schlüssel: %v", name, err)
		}
		release()
		u.Close()
	}
	u := f.unlock()
	defer u.Close()
	infos, err := u.Verify()
	if err != nil || len(infos) != 3 {
		t.Fatalf("Verify: %d Einträge, %v", len(infos), err)
	}
}

func TestPrivateKeyNeverOnDiskInPlaintext(t *testing.T) {
	f := newFixture(t)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	f.importKey("gh", ed)
	seed := string(ed.Seed())
	filepath.Walk(f.dir, func(p string, fi os.FileInfo, err error) error {
		if fi.IsDir() {
			return nil
		}
		raw, _ := os.ReadFile(p)
		if strings.Contains(string(raw), seed) || strings.Contains(string(raw), "PRIVATE KEY") {
			t.Errorf("%s enthält Klartext des privaten Schlüssels", p)
		}
		return nil
	})
}

func TestListDoesNotUnlock(t *testing.T) {
	f := newFixture(t)
	info := f.importKey("gh", genKeys(t)["ed25519"])
	before := f.enclave.unwraps

	list, err := f.vault.List()
	if err != nil {
		t.Fatal(err)
	}
	if f.enclave.unwraps != before {
		t.Fatal("List darf den Vault Key nicht entpacken (kein Touch ID für ssh-add -L)")
	}
	if len(list) != 1 || list[0].Name != "gh" || list[0].Comment != "gh@test" ||
		string(list[0].PublicKey.Marshal()) != string(info.PublicKey.Marshal()) {
		t.Fatalf("List: %+v", list)
	}
}

func TestDuplicateNameRejected(t *testing.T) {
	f := newFixture(t)
	f.importKey("gh", genKeys(t)["ed25519"])
	u := f.unlock()
	defer u.Close()
	if _, err := u.Import(genKeys(t)["ed25519"], "gh", ""); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("gleicher Name: %v, erwartet ErrDuplicate", err)
	}
}

func TestDuplicateKeyRejected(t *testing.T) {
	f := newFixture(t)
	key := genKeys(t)["ed25519"]
	f.importKey("gh", key)
	u := f.unlock()
	defer u.Close()
	if _, err := u.Import(key, "gh2", ""); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("gleicher Schlüssel: %v, erwartet ErrDuplicate", err)
	}
}

func TestRemove(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	a := f.importKey("a", keys["ed25519"])
	f.importKey("b", keys["ecdsa"])

	u := f.unlock()
	if _, err := u.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Remove("a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zweites Remove: %v, erwartet ErrNotFound", err)
	}
	u.Close()

	if _, err := os.Stat(f.entryPath(a)); !os.IsNotExist(err) {
		t.Error("Eintragsdatei sollte gelöscht sein")
	}
	list, _ := f.vault.List()
	if len(list) != 1 || list[0].Name != "b" {
		t.Fatalf("nach Remove: %+v", list)
	}
	f.expectVerify(nil)
}

func TestDeniedUnwrapFails(t *testing.T) {
	f := newFixture(t)
	f.enclave.deny = errors.New("Touch ID abgebrochen")
	if _, err := f.vault.Unlock("test"); err == nil {
		t.Fatal("Unlock muss fehlschlagen, wenn die Secure Enclave ablehnt")
	}
}

// --- Manipulation (DESIGN.md, STRIDE „Tampering“)

func TestTamperedCiphertextDetected(t *testing.T) {
	f := newFixture(t)
	info := f.importKey("gh", genKeys(t)["ed25519"])
	f.editJSON(f.entryPath(info), func(m map[string]any) {
		ct := []byte(m["ciphertext"].(string))
		ct[10] ^= 1 // ein Base64-Zeichen ändern
		m["ciphertext"] = string(ct)
	})
	f.expectVerify(ErrTampered)
}

func TestTamperedEntryMetadataDetected(t *testing.T) {
	for _, field := range []string{"name", "comment", "public_key", "created"} {
		t.Run(field, func(t *testing.T) {
			f := newFixture(t)
			info := f.importKey("gh", genKeys(t)["ed25519"])
			other := f.importKey("other", genKeys(t)["ecdsa"])
			f.editJSON(f.entryPath(info), func(m map[string]any) {
				if field == "public_key" {
					raw, _ := os.ReadFile(f.entryPath(other))
					var o map[string]any
					json.Unmarshal(raw, &o)
					m[field] = o["public_key"]
				} else {
					m[field] = "x"
				}
			})
			f.expectVerify(ErrTampered)
		})
	}
}

// Ein kaputter Eintrag darf die anderen nicht blockieren; Signieren bleibt trotzdem strikt.
func TestBrokenEntryDoesNotHideOthers(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	bad := f.importKey("bad", keys["ed25519"])
	f.importKey("good", keys["ecdsa"])
	os.Remove(f.entryPath(bad)) // z. B. von iCloud noch nicht geliefert

	list, err := f.vault.List()
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("List: Fehler %v, erwartet ErrTampered für den kaputten Eintrag", err)
	}
	if len(list) != 1 || list[0].Name != "good" {
		t.Fatalf("List: %+v, erwartet nur good", list)
	}

	var warned []error
	k := NewKeys(f.vault, "x")
	k.Warn = func(err error) { warned = append(warned, err) }
	entries, err := k.List()
	if err != nil || len(entries) != 1 || len(warned) != 1 {
		t.Fatalf("Keys.List: %d Einträge, err %v, %d Warnungen", len(entries), err, len(warned))
	}
	u := f.unlock()
	defer u.Close()
	if _, _, err := u.Signer(bad.ID); !errors.Is(err, ErrTampered) {
		t.Fatalf("Signer für kaputten Eintrag: %v", err)
	}
}

func TestSwappedEntryFilesDetected(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	a := f.importKey("a", keys["ed25519"])
	b := f.importKey("b", keys["ecdsa"])
	ra, _ := os.ReadFile(f.entryPath(a))
	rb, _ := os.ReadFile(f.entryPath(b))
	os.WriteFile(f.entryPath(a), rb, 0o600)
	os.WriteFile(f.entryPath(b), ra, 0o600)

	f.expectVerify(ErrTampered)
	u := f.unlock()
	defer u.Close()
	if _, _, err := u.Signer(a.ID); !errors.Is(err, ErrTampered) {
		t.Fatalf("Signer nach Vertauschen: %v, erwartet ErrTampered", err)
	}
}

func TestDeletedEntryDetected(t *testing.T) {
	f := newFixture(t)
	info := f.importKey("gh", genKeys(t)["ed25519"])
	os.Remove(f.entryPath(info))
	f.expectVerify(ErrTampered)
}

func TestUnlistedEntryFileReported(t *testing.T) {
	f := newFixture(t)
	info := f.importKey("gh", genKeys(t)["ed25519"])
	raw, _ := os.ReadFile(f.entryPath(info))
	// z. B. eine iCloud-Konfliktkopie oder ein eingeschleuster Eintrag
	os.WriteFile(f.path("keys", "gh 2.json"), raw, 0o600)
	f.expectVerify(ErrTampered)

	list, err := f.vault.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List darf nur Einträge aus dem Manifest zeigen: %d, %v", len(list), err)
	}
}

func TestEntryFromOtherVaultRejected(t *testing.T) {
	f := newFixture(t)
	g := newFixture(t)
	g.vault.Enclave, g.vault.Device = f.vault.Enclave, f.vault.Device // gleiches Gerät, anderer Tresor
	os.RemoveAll(g.dir)
	if err := g.vault.Init(true); err != nil {
		t.Fatal(err)
	}
	foreign := g.importKey("gh", genKeys(t)["ed25519"])
	own := f.importKey("gh", genKeys(t)["ed25519"])

	raw, _ := os.ReadFile(g.entryPath(foreign))
	os.WriteFile(f.entryPath(own), raw, 0o600)
	f.expectVerify(ErrTampered)
}

func TestManifestEditDetected(t *testing.T) {
	cases := map[string]func(map[string]any){
		"counter":     func(m map[string]any) { m["counter"] = m["counter"].(float64) + 5 },
		"mac fehlt":   func(m map[string]any) { delete(m, "mac") },
		"eintrag weg": func(m map[string]any) { m["entries"] = map[string]any{} },
		"fremdes feld": func(m map[string]any) {
			m["extra"] = true
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.importKey("gh", genKeys(t)["ed25519"])
			f.editJSON(f.path("manifest.json"), edit)
			f.expectVerify(ErrTampered)
		})
	}
}

func TestOldManifestDetected(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	gh := f.importKey("gh", keys["ed25519"])
	old, _ := os.ReadFile(f.path("manifest.json"))

	u := f.unlock()
	if _, err := u.Remove(gh.Name); err != nil { // z. B. nach Schlüsseltausch entfernt
		t.Fatal(err)
	}
	u.Close()
	os.WriteFile(f.path("manifest.json"), old, 0o600) // Angreifer spielt alte Version zurück

	if _, err := f.vault.Unlock("test"); !errors.Is(err, ErrRollback) {
		t.Fatalf("altes Manifest: %v, erwartet ErrRollback", err)
	}
}

func TestSubstitutedVaultDetected(t *testing.T) {
	f := newFixture(t)
	f.importKey("gh", genKeys(t)["ed25519"])

	// Angreifer kennt den öffentlichen Geräteschlüssel und baut einen eigenen Tresor dafür.
	evil := &Vault{
		Dir:     filepath.Join(t.TempDir(), "evil"),
		State:   OpenState(filepath.Join(t.TempDir(), "state.json")),
		Enclave: f.vault.Enclave,
		Device:  f.vault.Device,
	}
	if err := evil.Init(false); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(f.dir)
	if err := os.Rename(evil.Dir, f.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := f.vault.Unlock("test"); !errors.Is(err, ErrVaultMismatch) {
		t.Fatalf("untergeschobener Tresor: %v, erwartet ErrVaultMismatch", err)
	}
}

// Wie oben, aber der Angreifer übernimmt auch die Tresor-ID. Erkennbar nur an der Key-ID,
// die das Gerät sich beim Binden gemerkt hat.
func TestSubstitutedVaultWithSameIDDetected(t *testing.T) {
	f := newFixture(t)
	orig, err := f.vault.readManifest()
	if err != nil {
		t.Fatal(err)
	}
	evilKey := randomBytes(vaultKeySize)
	wrapped, _ := f.enclave.Wrap(f.enclave.pub, evilKey)
	m := Manifest{
		Format: formatVersion, VaultID: orig.VaultID, Counter: orig.Counter + 100,
		Devices: []DeviceRecord{{ID: f.vault.Device.ID, Name: "x", PublicKey: f.enclave.pub, WrappedKey: wrapped, Added: now()}},
		Entries: map[string]string{},
	}
	keys, _ := deriveKeys(evilKey, m.VaultID)
	if err := f.vault.writeManifest(m, keys.mac); err != nil {
		t.Fatal(err)
	}
	if _, err := f.vault.Unlock("test"); !errors.Is(err, ErrVaultMismatch) {
		t.Fatalf("fremder Vault Key unter gleicher ID: %v, erwartet ErrVaultMismatch", err)
	}
}

// Review-Befund 1: Ohne Bindung darf ein Gerät keinem Tresor vertrauen (kein TOFU).
func TestUnboundDeviceRefusesUnlock(t *testing.T) {
	f := newFixture(t)
	f.vault.State = OpenState(filepath.Join(t.TempDir(), "leer.json")) // z. B. state.json verloren
	before := f.enclave.unwraps
	if _, err := f.vault.Unlock("test"); !errors.Is(err, ErrNotBound) {
		t.Fatalf("ungebundenes Gerät: %v, erwartet ErrNotBound", err)
	}
	if f.enclave.unwraps != before {
		t.Fatal("ohne Bindung darf gar nicht erst entpackt werden")
	}
}

// Review-Befund 3: gelöschtes Manifest fällt auf, und init überschreibt die Bindung nicht still.
func TestDeletedManifestIsTamperingNotFreshStart(t *testing.T) {
	f := newFixture(t)
	f.importKey("gh", genKeys(t)["ed25519"])
	os.Remove(f.path("manifest.json"))
	if _, err := f.vault.List(); !errors.Is(err, ErrTampered) {
		t.Fatalf("List ohne Manifest: %v, erwartet ErrTampered", err)
	}
	if err := f.vault.Init(false); !errors.Is(err, ErrAlreadyBound) {
		t.Fatalf("Init bei bestehender Bindung: %v, erwartet ErrAlreadyBound", err)
	}
	if err := f.vault.Init(true); err != nil {
		t.Fatalf("Init mit replace: %v", err)
	}
}

// Review-Befund 4: IDs aus dem Manifest landen in Dateipfaden.
func TestInvalidEntryIDRejected(t *testing.T) {
	f := newFixture(t)
	f.importKey("gh", genKeys(t)["ed25519"])
	u := f.unlock()
	m, err := u.load()
	if err != nil {
		t.Fatal(err)
	}
	m.Entries["../../../etc/x"] = "00"
	if err := u.commit(m); err != nil {
		t.Fatal(err)
	}
	u.Close()
	list, err := f.vault.List()
	if !errors.Is(err, ErrTampered) || !strings.Contains(err.Error(), "ungültige Eintrags-ID") || len(list) != 1 {
		t.Fatalf("List: %d Einträge, %v", len(list), err)
	}
	f.expectVerify(ErrTampered)
}

func TestControlCharactersNeutralised(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()
	if _, err := u.Import(genKeys(t)["ed25519"], "gh\x1b[2J", ""); err == nil {
		t.Fatal("Name mit Steuerzeichen muss abgelehnt werden")
	}
	info, err := u.Import(genKeys(t)["ed25519"], "gh", "evil\x1b]0;title\x07\u202e")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(info.Comment, "\x1b\x07\u202e") {
		t.Fatalf("Kommentar nicht bereinigt: %q", info.Comment)
	}
}

func TestUnknownDevice(t *testing.T) {
	f := newFixture(t)
	f.vault.Device = Device{ID: "dev-2", Name: "Anderer Mac", PublicKey: []byte("x")}
	if _, err := f.vault.Unlock("test"); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("fremdes Gerät: %v, erwartet ErrUnknownDevice", err)
	}
}

// --- iCloud

func TestEvictedFileReported(t *testing.T) {
	f := newFixture(t)
	os.Rename(f.path("manifest.json"), f.path(".manifest.json.icloud"))
	if _, err := f.vault.List(); !errors.Is(err, ErrEvicted) {
		t.Fatalf("ausgelagertes Manifest: %v, erwartet ErrEvicted", err)
	}
}

func TestNotInitialized(t *testing.T) {
	v := &Vault{Dir: filepath.Join(t.TempDir(), "nix"), State: OpenState(filepath.Join(t.TempDir(), "s.json"))}
	if _, err := v.List(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("leerer Ordner: %v, erwartet ErrNotInitialized", err)
	}
}

// --- OpenSSH-Import

func TestParseOpenSSH(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	plain, err := ssh.MarshalPrivateKey(ed, "c")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := ssh.MarshalPrivateKeyWithPassphrase(ed, "c", []byte("geheim"))
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	pass := func(p string) func() ([]byte, error) {
		return func() ([]byte, error) { asked++; return []byte(p), nil }
	}

	if _, err := ParseOpenSSH(pem.EncodeToMemory(plain), pass("unused")); err != nil || asked != 0 {
		t.Fatalf("unverschlüsselt: %v, Passphrase %d-mal gefragt", err, asked)
	}
	key, err := ParseOpenSSH(pem.EncodeToMemory(enc), pass("geheim"))
	if err != nil {
		t.Fatalf("verschlüsselt: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil || string(signer.PublicKey().Marshal()) != string(mustPub(t, ed).Marshal()) {
		t.Fatalf("falscher Schlüssel: %v", err)
	}
	if _, err := ParseOpenSSH(pem.EncodeToMemory(enc), pass("falsch")); err == nil {
		t.Fatal("falsche Passphrase muss fehlschlagen")
	}
}

func mustPub(t *testing.T, k ed25519.PrivateKey) ssh.PublicKey {
	p, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return p
}
