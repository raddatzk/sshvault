// Package enclave talks to the Swift helper sshvault-se (Secure Enclave, Touch ID).
// One invocation per operation; input and output via pipes, never via files.
package enclave

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Prompt shows the Touch ID dialog “"sshvault-se" wants to <reason>”.
func (h *Helper) Prompt(reason string) error {
	_, err := h.run(nil, "prompt", "--reason", reason)
	return err
}

// Watch starts `sshvault-se watch` and delivers its events (locked, sleep, …) until the
// helper exits or ctx expires. The helper exits on its own when stdin closes.
func (h *Helper) Watch(ctx context.Context, events func(string)) error {
	cmd := exec.CommandContext(ctx, h.Path, "watch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	readEvents(stdout, events)
	return cmd.Wait()
}

func readEvents(r io.Reader, events func(string)) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		var ev struct {
			Event string `json:"event"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Event != "" {
			events(ev.Event)
		}
	}
}

// Helper invokes sshvault-se. KeyPath is the device key (Secure Enclave blob, usable only
// on this Mac), not in the iCloud vault.
type Helper struct {
	Path    string
	KeyPath string // the key blob as a file (ad-hoc builds) and, always, KeyPath.pub
	// Store "keychain:ACCOUNT" keeps the key blob in the data protection keychain (team-signed
	// helper in the app bundle, M6.4); "" = the file KeyPath.
	Store string
	// Preauth: before unwrapping, evaluate an LAContext with the text and pass the same
	// context to the Secure Enclave. One dialog with our text instead of the default text (M0).
	Preauth bool
	// Timeout cancels dialogs that nobody answers (0 = unlimited).
	Timeout time.Duration
}

// AllowHelperOverride is "no" in the app's build (-ldflags -X): there $SSHVAULT_SE is ignored, so
// that nobody can hand the signed CLI a helper of their own (it would see the vault key when
// wrapping it for a new Mac).
var AllowHelperOverride = "yes"

// FindHelper locates sshvault-se: $SSHVAULT_SE (tests, not in the app), otherwise next to the
// sshvault binary. Not in PATH, so that no arbitrary sshvault-se gets to see the vault key.
func FindHelper() (string, error) {
	if p := os.Getenv("SSHVAULT_SE"); p != "" && AllowHelperOverride == "yes" {
		return p, nil
	}
	if exe, err := os.Executable(); err == nil {
		if exe, err = filepath.EvalSymlinks(exe); err == nil {
			if p, ok := findHelperIn(filepath.Dir(exe)); ok {
				return p, nil
			}
		}
	}
	return "", errors.New("sshvault: helper sshvault-se not found next to sshvault (make build or scripts/install.sh)")
}

// findHelperIn looks in dir for the helper as a nested app (app bundle, Contents/Helpers) or as
// a plain binary (make build, Homebrew formula).
func findHelperIn(dir string) (string, bool) {
	for _, p := range []string{
		filepath.Join(dir, "sshvault-se.app", "Contents", "MacOS", "sshvault-se"),
		filepath.Join(dir, "sshvault-se"),
	} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, true
		}
	}
	return "", false
}

type response struct {
	OK         bool   `json:"ok"`
	Available  bool   `json:"available"`
	Trusted    bool   `json:"trusted"`
	Error      string `json:"error"`
	Domain     string `json:"domain"`
	Code       int    `json:"code"`
	PublicKey  string `json:"publicKey"`
	Blob       []byte `json:"blob"`
	Plaintext  []byte `json:"plaintext"` // []byte: json decodes Base64 directly, without an intermediate string
	Underlying string `json:"underlying"`
}

// ErrCanceled: Touch ID dialog canceled or declined.
var ErrCanceled = errors.New("sshvault: approval canceled")

func (h *Helper) run(stdin []byte, args ...string) (*response, error) {
	ctx := context.Background()
	if h.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, h.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, h.Path, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	defer clear(stdout.Bytes())
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("%w (no answer after %v)", ErrCanceled, h.Timeout)
	}

	var r response
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &r); err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("sshvault-se %s: %v: %s", args[0], runErr, strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("sshvault-se %s: unreadable response: %v", args[0], err)
	}
	if !r.OK {
		// LAErrorUserCancel (-2), SystemCancel (-4), AppCancel (-9); CryptoKit reports
		// canceled prompts as errSecUserCanceled (-128) or authenticationFailed.
		if r.Domain == "com.apple.LocalAuthentication" && (r.Code == -2 || r.Code == -4 || r.Code == -9) ||
			strings.Contains(r.Underlying, "-128") || strings.Contains(r.Error, "-128") {
			return nil, fmt.Errorf("%w (%s)", ErrCanceled, r.Error)
		}
		return nil, fmt.Errorf("sshvault-se %s: %s", args[0], r.Error)
	}
	return &r, nil
}

// Generate creates the device key. policy: biometry (Touch ID), presence (Touch ID
// or password) or none (tests only).
func (h *Helper) keyArgs() []string {
	args := []string{"--key", h.KeyPath}
	if h.Store != "" {
		args = append(args, "--store", h.Store)
	}
	return args
}

func (h *Helper) Generate(policy string) ([]byte, error) {
	r, err := h.run(nil, append(append([]string{"keygen"}, h.keyArgs()...), "--policy", policy)...)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(r.PublicKey)
}

// PublicKey reads the public part of the device key (without Touch ID).
func (h *Helper) PublicKey() ([]byte, error) {
	r, err := h.run(nil, append([]string{"pubkey"}, h.keyArgs()...)...)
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
	args := append(append([]string{"unwrap"}, h.keyArgs()...), "--reason", reason)
	if h.Preauth {
		args = append(args, "--preauth")
	}
	r, err := h.run([]byte(base64.StdEncoding.EncodeToString(blob)), args...)
	if err != nil {
		return nil, err
	}
	return r.Plaintext, nil
}

// KeychainAvailable reports whether the helper can use the keychain access group (team-signed
// app bundle with the entitlement).
func (h *Helper) KeychainAvailable() (bool, error) {
	r, err := h.run(nil, "keychain")
	if err != nil {
		return false, err
	}
	return r.Available, nil
}

// MigrateToKeychain moves the key file KeyPath into the keychain under account.
func (h *Helper) MigrateToKeychain(account string) error {
	_, err := h.run(nil, "migrate", "--key", h.KeyPath, "--store", KeychainStore(account))
	return err
}

// DeleteKey removes the key blob (file or keychain item); KeyPath.pub is left to the caller.
func (h *Helper) DeleteKey() error {
	_, err := h.run(nil, append([]string{"delete-key"}, h.keyArgs()...)...)
	return err
}

// VerifyPID reports whether a process is the sshvault app or CLI of the helper's team. An
// ad-hoc helper has no team and trusts every process (only the UID check applies then).
func (h *Helper) VerifyPID(pid int) (bool, error) {
	r, err := h.run(nil, "verify-pid", "--pid", fmt.Sprint(pid))
	if err != nil {
		return false, err
	}
	return r.Trusted, nil
}

// KeychainStore is the --store value for an account.
func KeychainStore(account string) string { return "keychain:" + account }
