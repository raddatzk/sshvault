package vault

import (
	"context"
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
	// Fast parameters for tests only; in production the strong defaults apply.
	recoveryParams = argon2Params{Time: 1, MemoryKiB: 64, Threads: 1}
}

// newDevice is another Mac on the same vault directory: its own Secure Enclave, its own state.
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

// p256Pub returns a valid P-256 public key (65 bytes, uncompressed).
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
	e.pub = v.Device.PublicKey // the double unwraps with the device's key
	return e
}

const (
	idB = "11111111-1111-4111-8111-111111111111"
	idC = "22222222-2222-4222-8222-222222222222"
)

// pair pairs b with f's vault, as the CLI and the user would.
func (f *fixture) pair(b *Vault) {
	f.t.Helper()
	enclaveOf(b)
	req, err := b.WritePairingRequest()
	if err != nil {
		f.t.Fatal(err)
	}
	reqs, problems := f.vault.PairingRequests()
	if len(problems) != 0 || len(reqs) != 1 {
		f.t.Fatalf("requests: %d, problems %v", len(reqs), problems)
	}
	if PairingCode(reqs[0]) != PairingCode(req) {
		f.t.Fatal("pairing code differs between the two devices")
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
		f.t.Fatal("fingerprint differs between the two devices")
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
		t.Fatalf("%s: signature: %v", v.Device.Name, err)
	}
}

// --- Pairing

func TestPairSecondDevice(t *testing.T) {
	f := newFixture(t)
	gh := f.importKey("github", genKeys(t)["ed25519"])
	b := f.newDevice(idB, "Second Mac")

	if _, err := b.Unlock("test"); !errors.Is(err, ErrNotBound) {
		t.Fatalf("before pairing: %v, expected ErrNotBound", err)
	}
	f.pair(b)
	signWith(t, b, gh)

	if reqs, _ := f.vault.PairingRequests(); len(reqs) != 0 {
		t.Fatal("request should be deleted after approval")
	}
	u := f.unlock()
	defer u.Close()
	devs, _ := u.Devices()
	if len(devs) != 2 || devs[1].Name != "Second Mac" {
		t.Fatalf("devices: %+v", devs)
	}
}

// A new Mac waiting for its approval asks iCloud for the current manifest (Fetch) before it
// looks: a Mac that only read its local copy did not see the approval until the file was opened
// by hand (2 Dec 2026, macOS VM).
func TestWaitForDeviceFetchesManifest(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "VM")
	enclaveOf(b)
	req, err := b.WritePairingRequest()
	if err != nil {
		t.Fatal(err)
	}
	var fetched []string
	b.Fetch = func(path string) {
		fetched = append(fetched, path)
		if len(fetched) == 2 { // the approval "arrives" with the second fetch
			u := f.unlock()
			defer u.Close()
			if err := u.ApprovePairing(req); err != nil {
				t.Error(err)
			}
		}
	}
	if err := b.WaitForDevice(context.Background(), time.Second, time.Millisecond, 3*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(fetched) != 2 || fetched[0] != filepath.Join(f.dir, "manifest.json") {
		t.Fatalf("fetched %v, want the manifest twice", fetched)
	}
}

func TestWaitForDeviceGivesUp(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "VM")
	if err := b.WaitForDevice(context.Background(), 20*time.Millisecond, time.Millisecond, time.Millisecond); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("err = %v, want ErrNoApproval", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.WaitForDevice(ctx, time.Second, time.Millisecond, time.Millisecond); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestPairingCodeBindsRequest(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Second Mac")
	enclaveOf(b)
	req, _ := b.WritePairingRequest()
	code := PairingCode(req)
	if len(code) != 14 || strings.Count(code, "-") != 2 {
		t.Fatalf("format: %q", code)
	}
	for name, edit := range map[string]func(*PairingRequest){
		"key":    func(r *PairingRequest) { r.PublicKey = p256Pub(t) },
		"name":   func(r *PairingRequest) { r.Name = "Other" },
		"device": func(r *PairingRequest) { r.DeviceID = idC },
	} {
		r := req
		edit(&r)
		if PairingCode(r) == code {
			t.Errorf("%s changed, pairing code unchanged", name)
		}
	}
}

func TestPairingRequestValidation(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Second Mac")
	enclaveOf(b)
	cases := map[string]func(map[string]any){
		"invalid key":        func(m map[string]any) { m["public_key"] = "BAAA" },
		"expired":            func(m map[string]any) { m["created"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) },
		"control characters": func(m map[string]any) { m["name"] = "x\x1b[2J" },
		"device ID":          func(m map[string]any) { m["device_id"] = "../x" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			// A fresh request per case: "expired" deletes its file.
			req, err := b.WritePairingRequest()
			if err != nil {
				t.Fatal(err)
			}
			f.editJSON(filepath.Join(f.dir, "pairing", req.ID+".json"), edit)
			reqs, problems := f.vault.PairingRequests()
			for _, r := range reqs {
				if r.ID == req.ID {
					t.Fatal("invalid request was offered")
				}
			}
			if len(problems) == 0 {
				t.Fatal("problem not reported")
			}
		})
	}
}

func TestPairingRefusesKnownDevice(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Second Mac")
	f.pair(b)
	// The request shows up again (e.g. an old iCloud copy): do not register twice.
	b.State = OpenState(filepath.Join(t.TempDir(), "s.json"))
	req, err := b.WritePairingRequest()
	if err != nil {
		t.Fatal(err)
	}
	u := f.unlock()
	defer u.Close()
	if err := u.ApprovePairing(req); err == nil {
		t.Fatal("an already registered device must not be paired again")
	}
}

// After the approval, an attacker with iCloud access swaps the manifest for a vault of their
// own for the new device's (public) key. The fingerprint gives it away.
func TestPairingSubstitutionShowsDifferentFingerprint(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Second Mac")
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
		t.Fatal("substituted vault shows the same fingerprint")
	}
}

func TestFingerprintHas80Bits(t *testing.T) {
	f := newFixture(t)
	u := f.unlock()
	defer u.Close()
	fp := u.Fingerprint()
	if len(fp) != 19 || strings.Count(fp, "-") != 3 {
		t.Fatalf("fingerprint %q: expected 16 characters in groups of 4 (80 bits)", fp)
	}
}

// Review M4: rebind must neither switch to a different vault nor lower the counter.
func TestRebindKeepsContinuity(t *testing.T) {
	f := newFixture(t)
	f.importKey("github", genKeys(t)["ed25519"])
	old, _ := os.ReadFile(f.path("manifest.json"))
	f.importKey("prod", genKeys(t)["ecdsa"])
	os.WriteFile(f.path("manifest.json"), old, 0o600) // older state
	u, err := f.vault.Inspect("test")
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Bind(); !errors.Is(err, ErrRollback) {
		t.Fatalf("Bind to older state: %v, expected ErrRollback", err)
	}
	u.Close()

	g := newFixture(t) // different vault, same device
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
		t.Fatalf("Bind to different vault: %v, expected ErrVaultMismatch", err)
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
		t.Fatalf("control characters in Status: %q", st.Devices[0].Name)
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

// --- Removing devices

func TestRemoveDevice(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Second Mac")
	f.pair(b)
	u := f.unlock()
	defer u.Close()

	if _, err := u.RemoveDevice(f.vault.Device.ID); err == nil {
		t.Fatal("this device must not be able to remove itself")
	}
	if _, err := u.RemoveDevice("Second Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unlock("test"); !errors.Is(err, ErrUnknownDevice) {
		t.Fatalf("removed device: %v, expected ErrUnknownDevice", err)
	}
	if _, err := u.RemoveDevice("Second Mac"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removing twice: %v", err)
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
		t.Fatal("second setup without replace must fail")
	}
	u.Close()

	c := f.newDevice(idC, "New Mac")
	enclaveOf(c)
	wrong := []byte(strings.Repeat("0", recoveryLength))
	if _, err := c.Recover(wrong); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	// Input as typed from paper: lower case, without hyphens, O instead of 0.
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
		t.Fatalf("format: %q", p)
	}
	if NewRecoveryPassphrase() == p {
		t.Fatal("same passphrase twice")
	}
	for _, bad := range []string{"", "too-short", p + "X", strings.Replace(p, string(p[0]), "U", 1)} {
		if _, err := NormalizePassphrase(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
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
	// The attacker sets absurd parameters to cripple a recover.
	f.editJSON(f.path("manifest.json"), func(m map[string]any) {
		m["recovery"].(map[string]any)["memory_kib"] = 64 * 1024 * 1024
	})
	c := f.newDevice(idC, "New Mac")
	enclaveOf(c)
	if _, err := c.Recover(mustNormalize(t, NewRecoveryPassphrase())); err == nil || !strings.Contains(err.Error(), "parameters") {
		t.Fatalf("excessive Argon2 parameters: %v", err)
	}
}

// A paired device can remove the original one (e.g. after loss). At least the removing
// device always remains, because a device cannot remove itself.
func TestRemoveDeviceAmbiguousName(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "MacBook Pro")
	f.pair(b)
	c := f.newDevice(idC, "MacBook Pro")
	f.pair(c)
	u := f.unlock()
	defer u.Close()
	if _, err := u.RemoveDevice("MacBook Pro"); err == nil || !strings.Contains(err.Error(), "multiple") {
		t.Fatalf("ambiguous name: %v", err)
	}
	if _, err := u.RemoveDevice(idC); err != nil {
		t.Fatal(err)
	}
}

func TestPairedDeviceCanRemoveOriginal(t *testing.T) {
	f := newFixture(t)
	b := f.newDevice(idB, "Second Mac")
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
		t.Fatalf("removed original device: %v", err)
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
	b := f.newDevice(idB, "Second Mac")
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

	// Local backup of the old state (review M4: protection against loss in iCloud conflicts).
	backups, _ := filepath.Glob(filepath.Join(filepath.Dir(f.vault.State.path), "backups", "*", "manifest.json"))
	if len(backups) != 1 {
		t.Fatalf("%d backups, expected 1", len(backups))
	}
	if b, _ := os.ReadFile(backups[0]); string(b) != string(oldManifest) {
		t.Fatal("backup does not contain the old manifest")
	}
	if keys, _ := filepath.Glob(filepath.Join(filepath.Dir(backups[0]), "keys", "*.json")); len(keys) != len(oldFiles) {
		t.Fatalf("backup: %d entries, expected %d", len(keys), len(oldFiles))
	}
	if newFP == oldFP {
		t.Fatal("fingerprint unchanged after rotation")
	}

	// This device: keeps working, everything verifiable, old files gone.
	signWith(t, f.vault, mustFind(t, f.vault, "github"))
	f.expectVerify(nil)
	for _, p := range oldFiles {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("old entry file %s still exists", filepath.Base(p))
		}
	}
	// Whoever knows the old vault key (stolen device) cannot get at the new entries.
	for _, info := range []Info{mustFind(t, f.vault, "github"), mustFind(t, f.vault, "prod")} {
		raw, _ := os.ReadFile(f.path("keys", info.ID+".json"))
		var e entryFile
		json.Unmarshal(raw, &e)
		if _, err := open(oldEntryKey, entryAAD(vaultID, e.ID, e.Format, info.PublicKey), e.Nonce, e.Ciphertext); err == nil {
			t.Fatal("new entry readable with old key")
		}
	}
	_, _ = gh, prod // IDs change on rotation; look up by name

	// Other device: must confirm the new fingerprint (rebind), then it continues.
	if _, err := b.Unlock("test"); !errors.Is(err, ErrVaultMismatch) {
		t.Fatalf("other device after rotation: %v, expected ErrVaultMismatch", err)
	}
	ub, err := b.Inspect("test")
	if err != nil {
		t.Fatal(err)
	}
	if ub.Fingerprint() != newFP {
		t.Fatal("other device sees a different fingerprint")
	}
	ub.Bind()
	ub.Close()
	signWith(t, b, mustFind(t, b, "prod"))

	// Recovery: only with the new passphrase (review M4: otherwise the old one opens old,
	// rolled-back manifests with the compromised key).
	c := f.newDevice(idC, "New Mac")
	enclaveOf(c)
	if _, err := c.Recover(pass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old passphrase after rotation: %v, expected ErrWrongPassphrase", err)
	}
	uc, err := c.Recover(newPass)
	if err != nil {
		t.Fatalf("recovery with new passphrase: %v", err)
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
	c := f.newDevice(idC, "New Mac")
	enclaveOf(c)
	if _, err := c.Recover(pass); !errors.Is(err, ErrNoRecovery) {
		t.Fatalf("recovery after rotation without passphrase: %v, expected ErrNoRecovery", err)
	}
}

// The agent holds an Unlocked for a long time. If another process rotates, it must unlock
// again instead of failing permanently.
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
	_, _, _ = k.Signer(entry) // may fail once
	entry, _ = k.Lookup(gh.PublicKey)
	if _, _, err := k.Signer(entry); err != nil {
		t.Fatalf("permanently locked after rotation: %v", err)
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
	t.Fatalf("%s not found", name)
	return Info{}
}
