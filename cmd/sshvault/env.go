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

	"sshvault/internal/enclave"
	"sshvault/internal/vault"
)

// env bündelt die Pfade: lokaler Ordner (Geräteschlüssel, Zustand, Socket) und Tresor-Ordner.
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
	return e, nil
}

// deviceFile ist device.json im lokalen Ordner: Kennung und Name dieses Macs.
type deviceFile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (e *env) deviceJSON() string { return filepath.Join(e.home, "device.json") }

// device liest Gerät und öffentlichen Geräteschlüssel, ohne die Secure Enclave zu fragen.
func (e *env) device() (vault.Device, error) {
	raw, err := os.ReadFile(e.deviceJSON())
	if errors.Is(err, fs.ErrNotExist) {
		return vault.Device{}, errors.New("sshvault: dieser Mac hat noch keinen Geräteschlüssel (sshvault init)")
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
	// Der öffentliche Schlüssel kommt aus der Secure Enclave, die .pub-Datei muss dazu passen:
	// Sonst würde der Vault Key (init, pair approve auf dem anderen Mac, recover) für einen
	// untergeschobenen Schlüssel verpackt (Review M2/M4). Gegen Schadcode, der auch
	// device.key selbst tauscht, hilft das nicht (DESIGN.md, Bedrohungsmodell).
	sePub, err := e.helper.PublicKey()
	if err != nil {
		return vault.Device{}, fmt.Errorf("sshvault: Geräteschlüssel: %w", err)
	}
	if string(sePub) != string(pub) {
		return vault.Device{}, fmt.Errorf("sshvault: %s.pub passt nicht zum Geräteschlüssel in der Secure Enclave", e.helper.KeyPath)
	}
	return vault.Device{ID: d.ID, Name: d.Name, PublicKey: pub}, nil
}

// ensureDevice legt bei Bedarf Geräteschlüssel und device.json an.
func (e *env) ensureDevice(policy string) (vault.Device, bool, error) {
	if d, err := e.device(); err == nil {
		return d, false, nil
	}
	if _, err := os.Stat(e.helper.KeyPath); err == nil {
		return vault.Device{}, false, fmt.Errorf("sshvault: %s existiert, aber device.json fehlt; nicht überschreiben", e.helper.KeyPath)
	}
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
	}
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
