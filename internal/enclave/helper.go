// Package enclave spricht mit dem Swift-Helfer sshvault-se (Secure Enclave, Touch ID).
// Ein Aufruf pro Operation; Ein- und Ausgabe über Pipes, nie über Dateien.
package enclave

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Helper ruft sshvault-se auf. KeyPath ist der Geräteschlüssel (Secure-Enclave-Blob,
// nur auf diesem Mac verwendbar), nicht im iCloud-Tresor.
type Helper struct {
	Path    string
	KeyPath string
}

// FindHelper sucht sshvault-se: $SSHVAULT_SE, neben dem sshvault-Programm, dann im PATH.
func FindHelper() (string, error) {
	if p := os.Getenv("SSHVAULT_SE"); p != "" {
		return p, nil
	}
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			p := filepath.Join(filepath.Dir(exe), "sshvault-se")
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	}
	p, err := exec.LookPath("sshvault-se")
	if err != nil {
		return "", errors.New("sshvault: Helfer sshvault-se nicht gefunden (make build, oder SSHVAULT_SE setzen)")
	}
	return p, nil
}

type response struct {
	OK         bool   `json:"ok"`
	Error      string `json:"error"`
	Domain     string `json:"domain"`
	Code       int    `json:"code"`
	PublicKey  string `json:"publicKey"`
	Blob       []byte `json:"blob"`
	Plaintext  []byte `json:"plaintext"` // []byte: json dekodiert Base64 direkt, ohne Zwischen-String
	Underlying string `json:"underlying"`
}

// ErrCanceled: Touch-ID-Dialog abgebrochen oder abgelehnt.
var ErrCanceled = errors.New("sshvault: Freigabe abgebrochen")

func (h *Helper) run(stdin []byte, args ...string) (*response, error) {
	cmd := exec.Command(h.Path, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	defer clear(stdout.Bytes())

	var r response
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &r); err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("sshvault-se %s: %v: %s", args[0], runErr, strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("sshvault-se %s: unlesbare Antwort: %v", args[0], err)
	}
	if !r.OK {
		// LAErrorUserCancel (-2), SystemCancel (-4), AppCancel (-9); CryptoKit meldet
		// abgebrochene Abfragen als errSecUserCanceled (-128) bzw. authenticationFailed.
		if r.Domain == "com.apple.LocalAuthentication" && (r.Code == -2 || r.Code == -4 || r.Code == -9) ||
			strings.Contains(r.Underlying, "-128") || strings.Contains(r.Error, "-128") {
			return nil, fmt.Errorf("%w (%s)", ErrCanceled, r.Error)
		}
		return nil, fmt.Errorf("sshvault-se %s: %s", args[0], r.Error)
	}
	return &r, nil
}

// Generate erzeugt den Geräteschlüssel. policy: biometry (Touch ID), presence (Touch ID
// oder Passwort) oder none (nur für Tests).
func (h *Helper) Generate(policy string) ([]byte, error) {
	r, err := h.run(nil, "keygen", "--key", h.KeyPath, "--policy", policy)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(r.PublicKey)
}

// PublicKey liest den öffentlichen Teil des Geräteschlüssels (ohne Touch ID).
func (h *Helper) PublicKey() ([]byte, error) {
	r, err := h.run(nil, "pubkey", "--key", h.KeyPath)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(r.PublicKey)
}

func (h *Helper) Wrap(devicePublicKey, plaintext []byte) ([]byte, error) {
	in := []byte(base64.StdEncoding.EncodeToString(plaintext))
	defer clear(in)
	r, err := h.run(in, "wrap", "--pub-b64", base64.StdEncoding.EncodeToString(devicePublicKey))
	if err != nil {
		return nil, err
	}
	return r.Blob, nil
}

func (h *Helper) Unwrap(blob []byte, reason string) ([]byte, error) {
	r, err := h.run([]byte(base64.StdEncoding.EncodeToString(blob)), "unwrap", "--key", h.KeyPath, "--reason", reason)
	if err != nil {
		return nil, err
	}
	return r.Plaintext, nil
}
