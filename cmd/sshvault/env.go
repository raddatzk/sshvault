package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"sshvault/internal/approve"
	"sshvault/internal/enclave"
	"sshvault/internal/i18n"
	"sshvault/internal/vault"
)

// env bundles the paths: local folder (device key, state, socket) and vault folder.
type env struct {
	home     string // ~/Library/Application Support/sshvault
	vaultDir string // iCloud Drive/sshvault
	helper   *enclave.Helper
}

func loadEnv() (*env, error) {
	userHome, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	e := &env{
		home:     os.Getenv("SSHVAULT_HOME"),
		vaultDir: os.Getenv("SSHVAULT_VAULT"),
	}
	if e.home == "" {
		e.home = filepath.Join(userHome, "Library", "Application Support", "sshvault")
	}
	if e.vaultDir == "" {
		e.vaultDir = filepath.Join(userHome, "Library", "Mobile Documents", "com~apple~CloudDocs", "sshvault")
	}
	if err := os.MkdirAll(e.home, 0o700); err != nil {
		return nil, err
	}
	path, err := enclave.FindHelper()
	if err != nil {
		return nil, err
	}
	e.helper = &enclave.Helper{Path: path, KeyPath: filepath.Join(e.home, "device.key")}
	if err := e.chooseKeyStore(); err != nil {
		return nil, err
	}
	return e, nil
}

// chooseKeyStore keeps the device key in the keychain when the helper can (team-signed app
// bundle, M6.4) and moves an existing device.key file there once. Ad-hoc builds keep the file.
func (e *env) chooseKeyStore() error {
	ok, err := e.helper.KeychainAvailable()
	if err != nil || !ok {
		return nil // older or ad-hoc helper: file
	}
	account, err := filepath.Abs(e.home)
	if err != nil {
		return err
	}
	if _, err := os.Stat(e.helper.KeyPath); err == nil {
		if err := e.helper.MigrateToKeychain(account); err != nil {
			return fmt.Errorf("sshvault: moving the device key into the keychain: %w", err)
		}
		fmt.Fprintln(os.Stderr, "Moved this Mac's device key into the keychain (only sshvault can read it there).")
	}
	e.helper.Store = enclave.KeychainStore(account)
	return nil
}

// deviceFile is device.json in the local folder: ID and name of this Mac.
type deviceFile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (e *env) deviceJSON() string { return filepath.Join(e.home, "device.json") }

// device reads the device and the public device key without unlocking anything (no Touch ID).
func (e *env) device() (vault.Device, error) {
	raw, err := os.ReadFile(e.deviceJSON())
	if errors.Is(err, fs.ErrNotExist) {
		return vault.Device{}, errors.New("sshvault: this Mac has no device key yet (sshvault init)")
	}
	if err != nil {
		return vault.Device{}, err
	}
	var d deviceFile
	if err := json.Unmarshal(raw, &d); err != nil {
		return vault.Device{}, fmt.Errorf("%s: %w", e.deviceJSON(), err)
	}
	pubText, err := os.ReadFile(e.helper.KeyPath + ".pub")
	if err != nil {
		return vault.Device{}, err
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pubText)))
	if err != nil {
		return vault.Device{}, err
	}
	// The public key comes from the Secure Enclave, and the .pub file must match it:
	// otherwise the vault key (init, pair approve on the other Mac, recover) would be wrapped
	// for a substituted key (review M2/M4). This does not help against malware that also
	// swaps device.key itself (DESIGN.md, threat model).
	if e.helper.Store == "" {
		if _, err := os.Stat(e.helper.KeyPath); errors.Is(err, fs.ErrNotExist) {
			return vault.Device{}, errors.New("sshvault: this Mac's device key is in the keychain of the sshvault app; " +
				"only the app's sshvault command can use it (brew install --cask raddatzk/tap/sshvault)")
		}
	}
	sePub, err := e.helper.PublicKey()
	if err != nil {
		return vault.Device{}, fmt.Errorf("sshvault: device key: %w", err)
	}
	if string(sePub) != string(pub) {
		return vault.Device{}, fmt.Errorf("sshvault: %s.pub does not match the device key in the Secure Enclave", e.helper.KeyPath)
	}
	return vault.Device{ID: d.ID, Name: d.Name, PublicKey: pub}, nil
}

// ensureDevice creates the device key and device.json if needed.
func (e *env) ensureDevice(policy string) (vault.Device, bool, error) {
	if d, err := e.device(); err == nil {
		return d, false, nil
	}
	if _, err := os.Stat(e.helper.KeyPath); err == nil {
		return vault.Device{}, false, fmt.Errorf("sshvault: %s exists, but device.json is missing; not overwriting", e.helper.KeyPath)
	}
	// In the keychain the helper itself refuses to overwrite an existing key.
	if _, err := e.helper.Generate(policy); err != nil {
		return vault.Device{}, false, err
	}
	name := os.Getenv("SSHVAULT_DEVICE_NAME")
	if name == "" {
		name = computerName()
	}
	d := deviceFile{ID: uuid(), Name: name}
	raw, _ := json.MarshalIndent(d, "", "  ")
	if err := os.WriteFile(e.deviceJSON(), raw, 0o600); err != nil {
		return vault.Device{}, false, err
	}
	dev, err := e.device()
	return dev, true, err
}

func (e *env) vault(dev vault.Device) *vault.Vault {
	return &vault.Vault{
		Dir:     e.vaultDir,
		State:   vault.OpenState(filepath.Join(e.home, "state.json")),
		Enclave: e.helper,
		Device:  dev,
		Fetch:   e.fetch,
	}
}

// fetch asks iCloud Drive for the current version of a vault file. Best effort: a vault outside
// iCloud Drive, a helper that does not know the command or no network only mean reading the
// local copy, as before.
func (e *env) fetch(path string) {
	h := *e.helper
	h.Timeout = 10 * time.Second // a download must not hold up the waiting loop for long
	h.Download(path)
}

func (e *env) existingVault() (*vault.Vault, error) {
	dev, err := e.device()
	if err != nil {
		return nil, err
	}
	return e.vault(dev), nil
}

func computerName() string {
	if out, err := exec.Command("/usr/sbin/scutil", "--get", "ComputerName").Output(); err == nil {
		if name := strings.TrimSpace(string(out)); name != "" {
			return name
		}
	}
	name, _ := os.Hostname()
	return name
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// dialog is the text of a Touch ID dialog in the system language (i18n), with the program that
// asked for it, so that a dialog started by another process says so (review after M6). Names
// from argv are cleaned of control and bidi characters. Terminal output stays English.
func dialog(id string, args ...any) string {
	lang := i18n.Detect()
	text := i18n.T(lang, id, cleanArgs(args)...)
	caller := approve.Caller()
	program := caller.Program
	if caller.App != "" && caller.App != program {
		program += ", " + caller.App
	}
	return i18n.T(lang, i18n.RequestedBy, text, approve.Printable(program))
}

// note is the text of a notification in the system language.
func note(id string, args ...any) string { return i18n.T(i18n.Detect(), id, cleanArgs(args)...) }

func cleanArgs(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		if s, ok := a.(string); ok {
			if r := []rune(s); len(r) > 100 {
				s = string(r[:100]) + "…"
			}
			a = approve.Printable(s)
		}
		out[i] = a
	}
	return out
}

// recordAction logs a sensitive action to sign.log and always shows a notification (it does not
// follow "notify no": these are rare and must stand out if you did not trigger them).
func recordAction(e *env, result, subject, fingerprint, notification string) {
	if err := approve.RecordAction(filepath.Join(e.home, "sign.log"), result, subject, fingerprint, approve.Caller()); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not write sign.log:", err)
	}
	e.notify("sshvault", notification, false)
}

// transientNotice is how long signature and unlock notices stay in Notification Center.
const transientNotice = 8 * time.Second

// notify shows a notification as sshvault through the helper in the app bundle; transient ones
// (signatures, unlock notices) are removed again after transientNotice, sensitive actions stay.
// Where the helper cannot post (ad-hoc builds) it falls back to osascript. If the user turned
// sshvault's notifications off in System Settings, nothing is shown.
func (e *env) notify(title, text string, transient bool) {
	var after time.Duration
	if transient {
		after = transientNotice
	}
	helperTitle := title
	if helperTitle == "sshvault" {
		helperTitle = "" // macOS already shows the app name
	}
	err := e.helper.Notify(helperTitle, text, after)
	if err != nil && !errors.Is(err, enclave.ErrNotificationsOff) {
		approve.NotifyMacOS(title, text)
	}
}
