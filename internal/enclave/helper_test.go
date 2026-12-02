package enclave

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Runs only with the real helper and Secure Enclave: SSHVAULT_SE=bin/sshvault-se go test ./internal/enclave
// Policy "none", so that no Touch ID dialog appears.
func TestHelperRoundTrip(t *testing.T) {
	path := os.Getenv("SSHVAULT_SE")
	if path == "" {
		t.Skip("SSHVAULT_SE not set")
	}
	abs, _ := filepath.Abs(path)
	h := &Helper{Path: abs, KeyPath: filepath.Join(t.TempDir(), "device.key")}

	pub, err := h.Generate("none")
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 65 || pub[0] != 4 {
		t.Fatalf("public key: %d bytes", len(pub))
	}
	again, err := h.PublicKey()
	if err != nil || !bytes.Equal(again, pub) {
		t.Fatalf("PublicKey: %v", err)
	}

	secret := []byte("0123456789abcdef0123456789abcdef")
	blob, err := h.Wrap(pub, secret)
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.Unwrap(blob, "Test")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("unwrapped != wrapped")
	}

	blob[len(blob)-1] ^= 1
	if _, err := h.Unwrap(blob, "Test"); err == nil {
		t.Fatal("modified ciphertext must fail")
	}
}

// In the app bundle the helper is a nested app (M6.0: only a bundle may carry the keychain
// entitlement); it wins over a plain binary next to sshvault.
func TestFindHelperIn(t *testing.T) {
	dir := t.TempDir()
	if _, ok := findHelperIn(dir); ok {
		t.Fatal("found a helper in an empty directory")
	}
	plain := filepath.Join(dir, "sshvault-se")
	os.WriteFile(plain, []byte("x"), 0o755)
	if p, ok := findHelperIn(dir); !ok || p != plain {
		t.Fatalf("plain helper: %q %v", p, ok)
	}
	nested := filepath.Join(dir, "sshvault-se.app", "Contents", "MacOS", "sshvault-se")
	os.MkdirAll(filepath.Dir(nested), 0o755)
	os.WriteFile(nested, []byte("x"), 0o755)
	if p, ok := findHelperIn(dir); !ok || p != nested {
		t.Fatalf("nested helper app: %q %v", p, ok)
	}
}

// fakeHelperApp writes a shell script that answers one request on fd 3 with answer, then keeps
// running for a while (like notify with --remove-after). It lies inside an .app like the real one.
func fakeHelperApp(t *testing.T, answer string) string {
	dir := filepath.Join(t.TempDir(), "sshvault-se.app", "Contents", "MacOS")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "sshvault-se")
	script := "#!/bin/sh\nread -r req <&3\necho \"$req\" > \"$0.req\"\necho '" + answer + "' >&3\nexec 3>&-\nsleep 3\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNotifyReturnsBeforeTheHelperEnds(t *testing.T) {
	p := fakeHelperApp(t, `{"ok":true}`)
	h := &Helper{Path: p, Timeout: time.Second} // the timeout must not kill the waiting helper
	start := time.Now()
	if err := h.Notify("", "signed with github", 8*time.Second); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Notify waited %v for the helper", d)
	}
	req, _ := os.ReadFile(p + ".req")
	if !bytes.Contains(req, []byte(`"notify","--text","signed with github","--remove-after","8.0"`)) {
		t.Fatalf("request: %s", req)
	}
}

func TestNotifyErrors(t *testing.T) {
	if err := (&Helper{Path: "/usr/local/bin/sshvault-se"}).Notify("", "x", 0); !errors.Is(err, ErrNoNotifications) {
		t.Fatalf("plain binary: %v", err)
	}
	h := &Helper{Path: fakeHelperApp(t, `{"ok":false,"error":"off","denied":true}`)}
	if err := h.Notify("", "x", 0); !errors.Is(err, ErrNotificationsOff) {
		t.Fatalf("denied: %v", err)
	}
}
