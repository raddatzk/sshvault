package enclave

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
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
