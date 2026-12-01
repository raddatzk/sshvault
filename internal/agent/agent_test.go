package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"testing"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

func newEd25519(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newRSA(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type recordingApprover struct {
	requests []Request
	err      error
}

func (r *recordingApprover) Approve(req Request) error {
	r.requests = append(r.requests, req)
	return r.err
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newSession(t *testing.T, approver Approver, signers ...ssh.Signer) (sshagent.ExtendedAgent, *MemoryKeys) {
	t.Helper()
	keys := NewMemoryKeys()
	for i, s := range signers {
		keys.Add(s, []string{"ed", "rsa", "third"}[i])
	}
	a := New(keys, approver, quiet)
	return a.Session(Peer{UID: 501, PID: 4242}), keys
}

func TestListReturnsPublicKeysWithComments(t *testing.T) {
	ed, r := newEd25519(t), newRSA(t)
	s, _ := newSession(t, AllowAll{}, ed, r)

	got, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("List: %d keys, want 2", len(got))
	}
	if string(got[0].Marshal()) != string(ed.PublicKey().Marshal()) || got[0].Comment != "ed" {
		t.Errorf("first key wrong: %s %q", got[0].Format, got[0].Comment)
	}
	if got[1].Format != ssh.KeyAlgoRSA || got[1].Comment != "rsa" {
		t.Errorf("second key wrong: %s %q", got[1].Format, got[1].Comment)
	}
}

func TestSignEd25519Verifies(t *testing.T) {
	ed := newEd25519(t)
	s, _ := newSession(t, AllowAll{}, ed)
	data := authData([]byte("sid"), "git", ed.PublicKey(), nil)

	sig, err := s.Sign(ed.PublicKey(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := ed.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("invalid signature: %v", err)
	}
}

func TestSignRSAHonoursHashFlags(t *testing.T) {
	r := newRSA(t)
	s, _ := newSession(t, AllowAll{}, newEd25519(t), r)
	data := authData([]byte("sid"), "git", r.PublicKey(), nil)

	for flags, format := range map[sshagent.SignatureFlags]string{
		sshagent.SignatureFlagRsaSha256: ssh.KeyAlgoRSASHA256,
		sshagent.SignatureFlagRsaSha512: ssh.KeyAlgoRSASHA512,
	} {
		sig, err := s.SignWithFlags(r.PublicKey(), data, flags)
		if err != nil {
			t.Fatalf("flags %d: %v", flags, err)
		}
		if sig.Format != format {
			t.Errorf("flags %d: format %s, want %s", flags, sig.Format, format)
		}
		if err := r.PublicKey().Verify(data, sig); err != nil {
			t.Errorf("flags %d: invalid signature: %v", flags, err)
		}
	}
}

func TestSignUnknownKeyFails(t *testing.T) {
	s, _ := newSession(t, AllowAll{}, newEd25519(t))
	other := newEd25519(t).PublicKey()
	if _, err := s.Sign(other, authData([]byte("sid"), "git", other, nil)); err == nil {
		t.Fatal("signing with an unknown key must fail")
	}
}

func TestApproverSeesPeerAndKeyAndCanDeny(t *testing.T) {
	ed := newEd25519(t)
	approver := &recordingApprover{err: errors.New("denied")}
	s, _ := newSession(t, approver, ed)

	if _, err := s.Sign(ed.PublicKey(), authData([]byte("sid"), "git", ed.PublicKey(), nil)); err == nil {
		t.Fatal("a denied approval must prevent the signature")
	}
	if len(approver.requests) != 1 {
		t.Fatalf("approver asked %d times, want 1", len(approver.requests))
	}
	req := approver.requests[0]
	if req.Peer.PID != 4242 || req.Peer.UID != 501 {
		t.Errorf("wrong peer: %+v", req.Peer)
	}
	if req.Comment != "ed" || req.Fingerprint != ssh.FingerprintSHA256(ed.PublicKey()) {
		t.Errorf("wrong key: %q %s", req.Comment, req.Fingerprint)
	}
}

// The approver must ask before decrypting; otherwise in M3 the Secure Enclave's Touch ID
// prompt would come before the dialog showing program and target host.
func TestApprovalHappensBeforeDecrypt(t *testing.T) {
	ed := newEd25519(t)
	order := []string{}
	keys := &orderKeys{MemoryKeys: NewMemoryKeys(), order: &order}
	keys.Add(ed, "ed")
	a := New(keys, ApproverFunc(func(Request) error {
		order = append(order, "approve")
		return errors.New("no")
	}), quiet)
	if _, err := a.Session(Peer{}).Sign(ed.PublicKey(), authData([]byte("sid"), "git", ed.PublicKey(), nil)); err == nil {
		t.Fatal("a denied approval must prevent the signature")
	}
	if len(order) != 1 || order[0] != "approve" {
		t.Fatalf("order %v: nothing may be decrypted when approval is denied", order)
	}
}

type orderKeys struct {
	*MemoryKeys
	order *[]string
}

func (k *orderKeys) Signer(e Entry) (ssh.Signer, func(), error) {
	*k.order = append(*k.order, "decrypt")
	return k.MemoryKeys.Signer(e)
}

func TestApproverNotAskedForUnknownKey(t *testing.T) {
	approver := &recordingApprover{}
	s, _ := newSession(t, approver, newEd25519(t))
	other := newEd25519(t).PublicKey()
	_, _ = s.Sign(other, authData([]byte("sid"), "git", other, nil))
	if len(approver.requests) != 0 {
		t.Fatal("no dialog may appear for unknown keys")
	}
}

func TestMutationsAreRefused(t *testing.T) {
	ed := newEd25519(t)
	s, keys := newSession(t, AllowAll{}, ed)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)

	checks := map[string]error{
		"Add":       s.Add(sshagent.AddedKey{PrivateKey: priv}),
		"Remove":    s.Remove(ed.PublicKey()),
		"RemoveAll": s.RemoveAll(),
		"Lock":      s.Lock([]byte("pw")),
		"Unlock":    s.Unlock([]byte("pw")),
	}
	for name, err := range checks {
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v, want ErrRefused", name, err)
		}
	}
	if list, _ := keys.List(); len(list) != 1 {
		t.Errorf("key list changed: %d entries", len(list))
	}
	if _, err := s.Signers(); err == nil {
		t.Error("Signers must not hand out private keys")
	}
}

func TestAuditSeesResult(t *testing.T) {
	ed := newEd25519(t)
	keys := NewMemoryKeys()
	keys.Add(ed, "ed")
	var events []Event
	a := New(keys, AllowAll{}, quiet)
	a.Audit = func(e Event) { events = append(events, e) }
	s := a.Session(Peer{PID: 7})
	if _, err := s.Sign(ed.PublicKey(), authData([]byte("sid"), "git", ed.PublicKey(), nil)); err != nil {
		t.Fatal(err)
	}
	a.Approver = ApproverFunc(func(Request) error { return errors.New("no") })
	_, _ = s.Sign(ed.PublicKey(), authData([]byte("sid"), "git", ed.PublicKey(), nil))
	if len(events) != 2 || events[0].Err != nil || events[0].Alg != ssh.KeyAlgoED25519 || events[1].Err == nil {
		t.Fatalf("Audit: %+v", events)
	}
	_, _ = s.Sign(ed.PublicKey(), []byte("SSHSIG-commit"))
	if len(events) != 3 || !errors.Is(events[2].Err, ErrNotAuthRequest) || events[2].Request.Comment != "ed" {
		t.Fatalf("refused commit signature missing from audit: %+v", events)
	}
}

func TestExtensionsUnsupported(t *testing.T) {
	s, _ := newSession(t, AllowAll{}, newEd25519(t))
	for _, ext := range []string{"query", "foo@example.com"} {
		if _, err := s.Extension(ext, nil); !errors.Is(err, sshagent.ErrExtensionUnsupported) {
			t.Errorf("%s: %v, want ErrExtensionUnsupported", ext, err)
		}
	}
}
