package vault

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() {
	// Schnelle Parameter nur für Tests; im Betrieb gelten die starken Standardwerte.
	recoveryParams = argon2Params{Time: 1, MemoryKiB: 64, Threads: 1}
}

// newDevice ist ein weiterer Mac am selben Tresor-Ordner: eigene Secure Enclave, eigener Zustand.
func (f *fixture) newDevice(id, name string) *Vault {
	f.t.Helper()
	enc := newFakeEnclave()
	return &Vault{
		Dir:     f.dir,
		State:   OpenState(filepath.Join(f.t.TempDir(), "state.json")),
		Enclave: enc,
		Device:  Device{ID: id, Name: name, PublicKey: p256Pub(f.t)},
	}
}

// p256Pub liefert einen gültigen öffentlichen P-256-Schlüssel (65 Byte, unkomprimiert).
func p256Pub(t *testing.T) []byte {
	t.Helper()
	k, err := ecdhP256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

func enclaveOf(v *Vault) *fakeEnclave {
	e := v.Enclave.(*fakeEnclave)
	e.pub = v.Device.PublicKey // das Double entpackt mit dem Schlüssel des Geräts
	return e
}

const (
	idB = "11111111-1111-4111-8111-111111111111"
	idC = "22222222-2222-4222-8222-222222222222"
)

// pair koppelt b an den Tresor von f, wie es CLI und Nutzer tun würden.
func (f *fixture) pair(b *Vault) {
	f.t.Helper()
	enclaveOf(b)
	req, err := b.WritePairingRequest()
	if err != nil {
		f.t.Fatal(err)
	}
	reqs, problems := f.vault.PairingRequests()
	if len(problems) != 0 || len(reqs) != 1 {
		f.t.Fatalf("Anfragen: %d, Probleme %v", len(reqs), problems)
	}
	if PairingCode(reqs[0]) != PairingCode(req) {
		f.t.Fatal("Prüfcode auf beiden Geräten verschieden")
	}
	u := f.unlock()
	defer u.Close()
	if err := u.ApprovePairing(reqs[0]); err != nil {
		f.t.Fatal(err)
	}
	ub, err := b.Inspect("test")
	if err != nil {
		f.t.Fatal(err)
	}
	defer ub.Close()
	if ub.Fingerprint() != u.Fingerprint() {
		f.t.Fatal("Fingerprint auf beiden Geräten verschieden")
	}
	if err := ub.Bind(); err != nil {
		f.t.Fatal(err)
	}
}

func signWith(t *testing.T, v *Vault, info Info) {
	t.Helper()
	u, err := v.Unlock("test")
	if err != nil {
		t.Fatalf("%s: Unlock: %v", v.Device.Name, err)
	}
	defer u.Close()
	s, release, err := u.Signer(info.ID)
	if err != nil {
		t.Fatalf("%s: Signer: %v", v.Device.Name, err)
	}
	defer release()
	sig, err := s.Sign(rand.Reader, []byte("x"))
	if err != nil || info.PublicKey.Verify([]byte("x"), sig) != nil {
		t.Fatalf("%s: Signatur: %v", v.Device.Name, err)
	}
}

// --- Kopplung

func TestPairSecondDevice(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	b := f.newDevice(idB, "Zweiter Mac")

	if _, err := b.Unlock("test"); !errors.Is(err, ErrNotBound) {
		t.Fatalf("vor der Kopplung: %v, erwartet ErrNotBound", err)
	}
	f.pair(b)
	signWith(t, b, gh)

	if reqs, _ := f.vault.PairingRequests(); len(reqs) != 0 {
		t.Fatal("Anfrage sollte nach der Freigabe gelöscht sein")
	}
	u := f.unlock()
	defer u.Close()
	devs, _ := u.Devices()
	if len(devs) != 2 || devs[1].Name != "Zweiter Mac" {
		t.Fatalf("Geräte: %+v", devs)
	}
}

func TestPairingCodeBindsRequest(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Zweiter Mac")
	enclaveOf(b)
	req, _ := b.WritePairingRequest()
	code := PairingCode(req)
	if len(code) != 14 || strings.Count(code, "-") != 2 {
		t.Fatalf("Format: %q", code)
	}
	for name, edit := range map[string]func(*PairingRequest){
		"Schlüssel": func(r *PairingRequest) { r.PublicKey = p256Pub(t) },
		"Name":      func(r *PairingRequest) { r.Name = "Anderer" },
		"Gerät":     func(r *PairingRequest) { r.DeviceID = idC },
	} {
		r := req
		edit(&r)
		if PairingCode(r) == code {
			t.Errorf("%s geändert, Prüfcode gleich", name)
		}
	}
}

func TestPairingRequestValidation(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Zweiter Mac")
	enclaveOf(b)
	req, _ := b.WritePairingRequest()
	path := filepath.Join(f.dir, "pairing", req.ID+".json")
	cases := map[string]func(map[string]any){
		"ungültiger Schlüssel": func(m map[string]any) { m["public_key"] = "BAAA" },
		"abgelaufen":           func(m map[string]any) { m["created"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) },
		"Steuerzeichen":        func(m map[string]any) { m["name"] = "x\x1b[2J" },
		"Geräte-ID":            func(m map[string]any) { m["device_id"] = "../x" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			b.WritePairingRequest()
			f.editJSON(path, edit)
			reqs, problems := f.vault.PairingRequests()
			for _, r := range reqs {
				if r.ID == req.ID {
					t.Fatal("ungültige Anfrage wurde angeboten")
				}
			}
			if len(problems) == 0 {
				t.Fatal("Problem nicht gemeldet")
			}
		})
	}
}

func TestPairingRefusesKnownDevice(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Zweiter Mac")
	f.pair(b)
	// Die Anfrage taucht erneut auf (z. B. alte iCloud-Kopie): nicht doppelt eintragen.
	b.State = OpenState(filepath.Join(t.TempDir(), "s.json"))
	req, err := b.WritePairingRequest()
	if err != nil {
		t.Fatal(err)
	}
	u := f.unlock()
	defer u.Close()
	if err := u.ApprovePairing(req); err == nil {
		t.Fatal("bereits eingetragenes Gerät darf nicht erneut gekoppelt werden")
	}
}

// Nach der Freigabe tauscht ein Angreifer mit iCloud-Zugriff das Manifest gegen einen eigenen
// Tresor für den (öffentlichen) Schlüssel des neuen Geräts. Der Fingerprint verrät es.
func TestPairingSubstitutionShowsDifferentFingerprint(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Zweiter Mac")
	enclaveOf(b)
	req, _ := b.WritePairingRequest()
	u := f.unlock()
	defer u.Close()
	if err := u.ApprovePairing(req); err != nil {
		t.Fatal(err)
	}
	genuine := u.Fingerprint()

	evil := &Vault{
		Dir:     filepath.Join(t.TempDir(), "evil"),
		State:   OpenState(filepath.Join(t.TempDir(), "evil.json")),
		Enclave: b.Enclave,
		Device:  b.Device,
	}
	if err := evil.Init(false); err != nil {
		t.Fatal(err)
	}
	os.Rename(filepath.Join(evil.Dir, manifestName), filepath.Join(f.dir, manifestName))

	ub, err := b.Inspect("test")
	if err != nil {
		t.Fatal(err)
	}
	defer ub.Close()
	if ub.Fingerprint() == genuine {
		t.Fatal("untergeschobener Tresor zeigt denselben Fingerprint")
	}
}

func TestFingerprintHas80Bits(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()
	fp := u.Fingerprint()
	if len(fp) != 19 || strings.Count(fp, "-") != 3 {
		t.Fatalf("Fingerprint %q: erwartet 16 Zeichen in 4er-Gruppen (80 Bit)", fp)
	}
}

// Review M4: rebind darf weder auf einen anderen Tresor wechseln noch den Zähler senken.
func TestRebindKeepsContinuity(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	old, _ := os.ReadFile(f.path("manifest.json"))
	f.importKey("prod", genKeys(t)["ecdsa"])
	os.WriteFile(f.path("manifest.json"), old, 0o600) // älterer Stand
	u, err := f.vault.Inspect("test")
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Bind(); !errors.Is(err, ErrRollback) {
		t.Fatalf("Bind auf älteren Stand: %v, erwartet ErrRollback", err)
	}
	u.Close()

	g := newFixture(t) // anderer Tresor, gleiches Gerät
	g.vault.Enclave, g.vault.Device = f.vault.Enclave, f.vault.Device
	os.RemoveAll(g.dir)
	g.vault.Init(true)
	os.RemoveAll(f.dir)
	os.Rename(g.dir, f.dir)
	u, err = f.vault.Inspect("test")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.Bind(); !errors.Is(err, ErrVaultMismatch) {
		t.Fatalf("Bind auf anderen Tresor: %v, erwartet ErrVaultMismatch", err)
	}
}

func TestStatusNeutralisesNames(t *testing.T) {
	f := newFixture(t)
	f.editJSON(f.path("manifest.json"), func(m map[string]any) {
		m["devices"].([]any)[0].(map[string]any)["name"] = "Mac\x1b]0;x\x07"
	})
	st, err := f.vault.Status()
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(st.Devices[0].Name, "\x1b\x07") {
		t.Fatalf("Steuerzeichen in Status: %q", st.Devices[0].Name)
	}
}

func TestBoundFingerprintMatches(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()
	fp, err := f.vault.BoundFingerprint()
	if err != nil || fp != u.Fingerprint() {
		t.Fatalf("BoundFingerprint %q, Unlocked %q, %v", fp, u.Fingerprint(), err)
	}
}

// --- Geräte entfernen

func TestRemoveDevice(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Zweiter Mac")
	f.pair(b)
	u := f.unlock()
	defer u.Close()

	if _, err := u.RemoveDevice(f.vault.Device.ID); err == nil {
		t.Fatal("das eigene Gerät darf nicht entfernt werden")
	}
	if _, err := u.RemoveDevice("Zweiter Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unlock("test"); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("entferntes Gerät: %v, erwartet ErrUnknownDevice", err)
	}
	if _, err := u.RemoveDevice("Zweiter Mac"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zweimal entfernen: %v", err)
	}
}

// --- Recovery

func TestRecoveryOnFreshDevice(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	pass := NewRecoveryPassphrase()
	u := f.unlock()
	if err := u.SetupRecovery(mustNormalize(t, pass), false); err != nil {
		t.Fatal(err)
	}
	if err := u.SetupRecovery(mustNormalize(t, pass), false); err == nil {
		t.Fatal("zweites Setup ohne replace muss scheitern")
	}
	u.Close()

	c := f.newDevice(idC, "Neuer Mac")
	enclaveOf(c)
	wrong := []byte(strings.Repeat("0", recoveryLength))
	if _, err := c.Recover(wrong); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("falsche Passphrase: %v", err)
	}
	// Eingabe so, wie man sie vom Papier abtippt: klein, ohne Bindestriche, O statt 0.
	typed := strings.ToLower(strings.ReplaceAll(pass, "-", " "))
	typed = strings.ReplaceAll(typed, "0", "o")
	uc, err := c.Recover(mustNormalize(t, typed))
	if err != nil {
		t.Fatal(err)
	}
	uc.Close()
	signWith(t, c, gh)
}

func TestRecoveryPassphraseFormat(t *testing.T) {
	p := NewRecoveryPassphrase()
	if len(p) != 35 || strings.Count(p, "-") != 5 {
		t.Fatalf("Format: %q", p)
	}
	if NewRecoveryPassphrase() == p {
		t.Fatal("zweimal dieselbe Passphrase")
	}
	for _, bad := range []string{"", "zu-kurz", p + "X", strings.Replace(p, string(p[0]), "U", 1)} {
		if _, err := NormalizePassphrase(bad); err == nil {
			t.Errorf("%q: Fehler erwartet", bad)
		}
	}
}

func TestRecoveryParamsBounded(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	if err := u.SetupRecovery(mustNormalize(t, NewRecoveryPassphrase()), false); err != nil {
		t.Fatal(err)
	}
	u.Close()
	// Angreifer setzt absurde Parameter, um ein recover lahmzulegen.
	f.editJSON(f.path("manifest.json"), func(m map[string]any) {
		m["recovery"].(map[string]any)["memory_kib"] = 64 * 1024 * 1024
	})
	c := f.newDevice(idC, "Neuer Mac")
	enclaveOf(c)
	if _, err := c.Recover(mustNormalize(t, NewRecoveryPassphrase())); err == nil || !strings.Contains(err.Error(), "Parameter") {
		t.Fatalf("überhöhte Argon2-Parameter: %v", err)
	}
}

// Ein gekoppeltes Gerät kann das ursprüngliche entfernen (z. B. nach Verlust). Es bleibt
// immer mindestens das entfernende Gerät übrig, weil das eigene nicht entfernbar ist.
func TestRemoveDeviceAmbiguousName(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "MacBook Pro")
	f.pair(b)
	c := f.newDevice(idC, "MacBook Pro")
	f.pair(c)
	u := f.unlock()
	defer u.Close()
	if _, err := u.RemoveDevice("MacBook Pro"); err == nil || !strings.Contains(err.Error(), "mehrere") {
		t.Fatalf("mehrdeutiger Name: %v", err)
	}
	if _, err := u.RemoveDevice(idC); err != nil {
		t.Fatal(err)
	}
}

func TestPairedDeviceCanRemoveOriginal(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Zweiter Mac")
	f.pair(b)
	ub, err := b.Unlock("test")
	if err != nil {
		t.Fatal(err)
	}
	defer ub.Close()
	if _, err := ub.RemoveDevice(f.vault.Device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.vault.Unlock("test"); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("entferntes Originalgerät: %v", err)
	}
}

func mustNormalize(t *testing.T, s string) []byte {
	t.Helper()
	b, err := NormalizePassphrase(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// --- Rotation

func TestRotate(t *testing.T) {
	f := newFixture(t)
	keys := genKeys(t)
	gh := f.importKey("github", keys["ed25519"])
	prod := f.importKey("prod", keys["ecdsa"])
	b := f.newDevice(idB, "Zweiter Mac")
	f.pair(b)
	pass := mustNormalize(t, NewRecoveryPassphrase())
	u := f.unlock()
	if err := u.SetupRecovery(pass, false); err != nil {
		t.Fatal(err)
	}
	oldFP := u.Fingerprint()
	vaultID := u.vaultID
	oldEntryKey := append([]byte(nil), u.keys.entry...)
	oldFiles, _ := filepath.Glob(f.path("keys", "*.json"))
	oldManifest, _ := os.ReadFile(f.path("manifest.json"))

	newPass := mustNormalize(t, NewRecoveryPassphrase())
	newFP, err := u.Rotate(newPass)
	if err != nil {
		t.Fatal(err)
	}
	u.Close()

	// Lokale Sicherung des alten Stands (Review M4: Schutz gegen Verlust bei iCloud-Konflikten).
	backups, _ := filepath.Glob(filepath.Join(filepath.Dir(f.vault.State.path), "backups", "*", "manifest.json"))
	if len(backups) != 1 {
		t.Fatalf("%d Sicherungen, erwartet 1", len(backups))
	}
	if b, _ := os.ReadFile(backups[0]); string(b) != string(oldManifest) {
		t.Fatal("Sicherung enthält nicht das alte Manifest")
	}
	if keys, _ := filepath.Glob(filepath.Join(filepath.Dir(backups[0]), "keys", "*.json")); len(keys) != len(oldFiles) {
		t.Fatalf("Sicherung: %d Einträge, erwartet %d", len(keys), len(oldFiles))
	}
	if newFP == oldFP {
		t.Fatal("Fingerprint nach Rotation unverändert")
	}

	// Dieses Gerät: läuft weiter, alles prüfbar, alte Dateien weg.
	signWith(t, f.vault, mustFind(t, f.vault, "github"))
	f.expectVerify(nil)
	for _, p := range oldFiles {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("alte Eintragsdatei %s liegt noch", filepath.Base(p))
		}
	}
	// Wer den alten Vault Key kennt (gestohlenes Gerät), kommt an die neuen Einträge nicht heran.
	for _, info := range []Info{mustFind(t, f.vault, "github"), mustFind(t, f.vault, "prod")} {
		raw, _ := os.ReadFile(f.path("keys", info.ID+".json"))
		var e entryFile
		json.Unmarshal(raw, &e)
		if _, err := open(oldEntryKey, entryAAD(vaultID, e.ID, e.Format, info.PublicKey), e.Nonce, e.Ciphertext); err == nil {
			t.Fatal("neuer Eintrag mit altem Schlüssel lesbar")
		}
	}
	_, _ = gh, prod // IDs ändern sich bei der Rotation; gesucht wird nach Namen

	// Anderes Gerät: muss den neuen Fingerprint bestätigen (rebind), dann geht es weiter.
	if _, err := b.Unlock("test"); !errors.Is(err, ErrVaultMismatch) {
		t.Fatalf("anderes Gerät nach Rotation: %v, erwartet ErrVaultMismatch", err)
	}
	ub, err := b.Inspect("test")
	if err != nil {
		t.Fatal(err)
	}
	if ub.Fingerprint() != newFP {
		t.Fatal("anderes Gerät sieht einen anderen Fingerprint")
	}
	ub.Bind()
	ub.Close()
	signWith(t, b, mustFind(t, b, "prod"))

	// Recovery: nur noch mit der neuen Passphrase (Review M4: die alte öffnet sonst alte,
	// zurückgespielte Manifeste mit dem kompromittierten Key).
	c := f.newDevice(idC, "Neuer Mac")
	enclaveOf(c)
	if _, err := c.Recover(pass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("alte Passphrase nach Rotation: %v, erwartet ErrWrongPassphrase", err)
	}
	uc, err := c.Recover(newPass)
	if err != nil {
		t.Fatalf("Recovery mit neuer Passphrase: %v", err)
	}
	uc.Close()
}

func TestRotateWithoutNewPassphraseDropsRecovery(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	pass := mustNormalize(t, NewRecoveryPassphrase())
	u := f.unlock()
	defer u.Close()
	u.SetupRecovery(pass, false)
	if _, err := u.Rotate(nil); err != nil {
		t.Fatal(err)
	}
	c := f.newDevice(idC, "Neuer Mac")
	enclaveOf(c)
	if _, err := c.Recover(pass); !errors.Is(err, ErrNoRecovery) {
		t.Fatalf("Recovery nach Rotation ohne Passphrase: %v, erwartet ErrNoRecovery", err)
	}
}

// Der Agent hält ein Unlocked über längere Zeit. Rotiert ein anderer Prozess, muss er neu
// entsperren statt dauerhaft zu scheitern.
func TestKeysRecoverAfterRotation(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	k := NewKeys(f.vault, "x")
	entry, _ := k.Lookup(gh.PublicKey)
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatal(err)
	}
	u := f.unlock()
	if _, err := u.Rotate(nil); err != nil {
		t.Fatal(err)
	}
	u.Close()
	entry, _ = k.Lookup(gh.PublicKey)
	_, _, _ = k.Signer(entry) // darf einmal scheitern
	entry, _ = k.Lookup(gh.PublicKey)
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatalf("nach Rotation dauerhaft gesperrt: %v", err)
	}
}

func mustFind(t *testing.T, v *Vault, name string) Info {
	t.Helper()
	list, err := v.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range list {
		if i.Name == name {
			return i
		}
	}
	t.Fatalf("%s nicht gefunden", name)
	return Info{}
}
