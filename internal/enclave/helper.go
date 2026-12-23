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
	"syscall"
	"time"
)

// Prompt shows the dialog “"sshvault-se" wants to <reason>” (Touch ID or the Mac password).
func (h *Helper) Prompt(reason string) error {
	_, err := h.run(nil, "prompt", "--reason", reason)
	return err
}

// ErrNotificationsOff: the user turned off notifications for sshvault (System Settings).
var ErrNotificationsOff = errors.New("sshvault: notifications are turned off for sshvault")

// ErrNoNotifications: the helper cannot post notifications (not inside the app bundle).
var ErrNoNotifications = errors.New("sshvault: the helper cannot post notifications")

// Notify shows a notification as sshvault. With removeAfter > 0 it is removed from Notification
// Center again after that time; Notify returns as soon as it is shown (the helper keeps running
// for the removal). The first call asks macOS for permission.
func (h *Helper) Notify(title, text string, removeAfter time.Duration) error {
	args, err := h.notifyArgs(title, text, removeAfter)
	if err != nil {
		return err
	}
	_, err = h.runDetached(args...)
	return err
}

func (h *Helper) notifyArgs(title, text string, removeAfter time.Duration) ([]string, error) {
	if !strings.Contains(h.Path, ".app/Contents/MacOS/") {
		return nil, ErrNoNotifications
	}
	args := []string{"notify", "--text", text}
	if title != "" {
		args = append(args, "--title", title)
	}
	if removeAfter > 0 {
		args = append(args, "--remove-after", fmt.Sprintf("%.1f", removeAfter.Seconds()))
	}
	return args, nil
}

// Action is a button of a notification.
type Action struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// NotifyActions is Notify with buttons. It returns as soon as the notification is shown; the
// channel then gets the ID of the clicked action, or "" once the notification is gone. The
// helper only reports the click over the request channel; what it means is decided here.
func (h *Helper) NotifyActions(title, text string, removeAfter time.Duration, actions []Action) (<-chan string, error) {
	args, err := h.notifyArgs(title, text, removeAfter)
	if err != nil {
		return nil, err
	}
	list, err := json.Marshal(actions)
	if err != nil {
		return nil, err
	}
	args = append(args, "--actions", string(list))
	var stderr bytes.Buffer
	cmd := exec.Command(h.Path)
	cmd.Stderr = &stderr
	ours, werr, err := startHelper(cmd, nil, args)
	if err != nil {
		return nil, err
	}
	lines := bufio.NewReader(io.LimitReader(ours, 1<<20))
	answer, _ := lines.ReadBytes('\n')
	if _, err := decode(answer, args[0], werr, &stderr); err != nil {
		ours.Close()
		go cmd.Wait()
		return nil, err
	}
	click := make(chan string, 1)
	go func() {
		defer cmd.Wait() // reap it once it is done
		defer ours.Close()
		line, _ := lines.ReadBytes('\n')
		var ev struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(line, &ev)
		for _, a := range actions {
			if a.ID == ev.Action {
				click <- a.ID
				return
			}
		}
		click <- ""
	}()
	return click, nil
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
	OK          bool   `json:"ok"`
	Available   bool   `json:"available"`
	Trusted     bool   `json:"trusted"`
	Error       string `json:"error"`
	Domain      string `json:"domain"`
	Code        int    `json:"code"`
	PublicKey   string `json:"publicKey"`
	Blob        []byte `json:"blob"`
	Plaintext   []byte `json:"plaintext"` // []byte: json decodes Base64 directly, without an intermediate string
	Underlying  string `json:"underlying"`
	Denied      bool   `json:"denied"`      // notify: the user turned notifications off
	Unsupported bool   `json:"unsupported"` // notify: the helper is not inside the app bundle
}

// ErrCanceled: Touch ID dialog canceled or declined.
var ErrCanceled = errors.New("sshvault: approval canceled")

// run sends one request to the helper over a socketpair (fd 3 in the helper): the command, its
// arguments and its input go over the socket, and so does the answer. A team-signed helper checks
// the audit token of the socket's peer, i.e. this process as it is now (M6.4, review after M6):
// a process that starts the helper and then execs our CLI cannot pass that check.
func (h *Helper) run(stdin []byte, args ...string) (*response, error) {
	return h.exchange(false, stdin, args...)
}

// runDetached is run for a helper that keeps working after its answer (notify): it returns with
// the answer and leaves the helper running, without the timeout that would kill it.
func (h *Helper) runDetached(args ...string) (*response, error) {
	return h.exchange(true, nil, args...)
}

func (h *Helper) exchange(detached bool, stdin []byte, args ...string) (*response, error) {
	ctx := context.Background()
	if h.Timeout > 0 && !detached {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, h.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, h.Path)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	ours, werr, err := startHelper(cmd, stdin, args)
	if err != nil {
		return nil, err
	}
	defer ours.Close()
	answer, _ := io.ReadAll(io.LimitReader(ours, 1<<20))
	defer clear(answer)
	var runErr error
	if detached {
		go cmd.Wait() // reap it once it is done
	} else {
		runErr = cmd.Wait()
	}
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("%w (no answer after %v)", ErrCanceled, h.Timeout)
	}
	if werr != nil && runErr == nil {
		runErr = werr
	}
	return decode(answer, args[0], runErr, &stderr)
}

// startHelper starts the helper with one end of a socketpair as fd 3 and sends the request over
// it. It returns our end and the error of sending, which matters only without an answer.
func startHelper(cmd *exec.Cmd, stdin []byte, args []string) (ours *os.File, sendErr, err error) {
	// Neither end may leak into a child under its own number (also not into another goroutine's
	// fork, hence ForkLock): fd 3 is a dup of theirs (dup2 clears close-on-exec there), and a
	// second copy would keep the socket open after the helper closes fd 3 (notify answers and
	// keeps running).
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, fmt.Errorf("sshvault-se: socketpair: %w", err)
	}
	ours = os.NewFile(uintptr(fds[0]), "sshvault-se request")
	theirs := os.NewFile(uintptr(fds[1]), "sshvault-se channel")
	cmd.ExtraFiles = []*os.File{theirs} // fd 3 in the helper
	if err := cmd.Start(); err != nil {
		theirs.Close()
		ours.Close()
		return nil, nil, err
	}
	theirs.Close()

	req, _ := json.Marshal(struct {
		Args  []string `json:"args"`
		Stdin string   `json:"stdin,omitempty"`
	}{args, string(stdin)})
	req = append(req, '\n')
	_, sendErr = ours.Write(req)
	clear(req)
	return ours, sendErr, nil
}

// decode reads the helper's answer to command; runErr and stderr explain a missing one.
func decode(answer []byte, command string, runErr error, stderr *bytes.Buffer) (*response, error) {
	var r response
	if err := json.Unmarshal(bytes.TrimSpace(answer), &r); err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("sshvault-se %s: %v: %s", command, runErr, strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("sshvault-se %s: unreadable response: %v", command, err)
	}
	if !r.OK && r.Denied {
		return nil, ErrNotificationsOff
	}
	if !r.OK && r.Unsupported {
		return nil, ErrNoNotifications
	}
	if !r.OK {
		// LAErrorUserCancel (-2), SystemCancel (-4), AppCancel (-9); CryptoKit reports
		// canceled prompts as errSecUserCanceled (-128) or authenticationFailed.
		if r.Domain == "com.apple.LocalAuthentication" && (r.Code == -2 || r.Code == -4 || r.Code == -9) ||
			strings.Contains(r.Underlying, "-128") || strings.Contains(r.Error, "-128") {
			return nil, fmt.Errorf("%w (%s)", ErrCanceled, r.Error)
		}
		return nil, fmt.Errorf("sshvault-se %s: %s", command, r.Error)
	}
	return &r, nil
}

// Generate creates the device key. policy: presence (Touch ID or the Mac password) or none
// (tests only).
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

// VerifyToken reports whether the process with this audit token (LOCAL_PEERTOKEN of a socket
// peer) is the sshvault app or CLI of the helper's team. An ad-hoc helper has no team and
// trusts every process (only the UID check applies then).
func (h *Helper) VerifyToken(token []byte) (bool, error) {
	r, err := h.run(nil, "verify-token", "--token", base64.StdEncoding.EncodeToString(token))
	if err != nil {
		return false, err
	}
	return r.Trusted, nil
}

// Download asks iCloud Drive for the current version of path (sshvault-se download), so that
// a change written on another Mac arrives without the file being opened by hand. Outside
// iCloud Drive it does nothing.
func (h *Helper) Download(path string) error {
	_, err := h.run(nil, "download", "--path", path)
	return err
}

// KeychainStore is the --store value for an account.
func KeychainStore(account string) string { return "keychain:" + account }
