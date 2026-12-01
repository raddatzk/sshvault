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
		t.Fatalf("List: %d Schlüssel, erwartet 2", len(got))
	}
	if string(got[0].Marshal()) != string(ed.PublicKey().Marshal()) || got[0].Comment != "ed" {
		t.Errorf("erster Schlüssel falsch: %s %q", got[0].Format, got[0].Comment)
	}
	if got[1].Format != ssh.KeyAlgoRSA || got[1].Comment != "rsa" {
		t.Errorf("zweiter Schlüssel falsch: %s %q", got[1].Format, got[1].Comment)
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
		t.Fatalf("Signatur ungültig: %v", err)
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
			t.Errorf("flags %d: Format %s, erwartet %s", flags, sig.Format, format)
		}
		if err := r.PublicKey().Verify(data, sig); err != nil {
			t.Errorf("flags %d: Signatur ungültig: %v", flags, err)
		}
	}
}

func TestSignUnknownKeyFails(t *testing.T) {
	s, _ := newSession(t, AllowAll{}, newEd25519(t))
	other := newEd25519(t).PublicKey()
	if _, err := s.Sign(other, authData([]byte("sid"), "git", other, nil)); err == nil {
		t.Fatal("Signatur mit unbekanntem Schlüssel erwartet Fehler")
	}
}

func TestApproverSeesPeerAndKeyAndCanDeny(t *testing.T) {
	ed := newEd25519(t)
	approver := &recordingApprover{err: errors.New("abgelehnt")}
	s, _ := newSession(t, approver, ed)

	if _, err := s.Sign(ed.PublicKey(), authData([]byte("sid"), "git", ed.PublicKey(), nil)); err == nil {
		t.Fatal("abgelehnte Freigabe muss die Signatur verhindern")
	}
	if len(approver.requests) != 1 {
		t.Fatalf("Approver %d-mal gefragt, erwartet 1", len(approver.requests))
	}
	req := approver.requests[0]
	if req.Peer.PID != 4242 || req.Peer.UID != 501 {
		t.Errorf("Peer falsch: %+v", req.Peer)
	}
	if req.Comment != "ed" || req.Fingerprint != ssh.FingerprintSHA256(ed.PublicKey()) {
		t.Errorf("Schlüssel falsch: %q %s", req.Comment, req.Fingerprint)
	}
}

// Der Approver muss vor dem Entschlüsseln fragen, sonst käme in M3 die Touch-ID-Abfrage
// der Secure Enclave vor dem Dialog mit Programm und Zielhost.
func TestApprovalHappensBeforeDecrypt(t *testing.T) {
	ed := newEd25519(t)
	order := []string{}
	keys := &orderKeys{MemoryKeys: NewMemoryKeys(), order: &order}
	keys.Add(ed, "ed")
	a := New(keys, ApproverFunc(func(Request) error {
		order = append(order, "approve")
		return errors.New("nein")
	}), quiet)
	if _, err := a.Session(Peer{}).Sign(ed.PublicKey(), authData([]byte("sid"), "git", ed.PublicKey(), nil)); err == nil {
		t.Fatal("abgelehnte Freigabe muss die Signatur verhindern")
	}
	if len(order) != 1 || order[0] != "approve" {
		t.Fatalf("Reihenfolge %v: bei abgelehnter Freigabe darf nichts entschlüsselt werden", order)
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
		t.Fatal("für unbekannte Schlüssel darf kein Dialog erscheinen")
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
			t.Errorf("%s: %v, erwartet ErrRefused", name, err)
		}
	}
	if list, _ := keys.List(); len(list) != 1 {
		t.Errorf("Schlüsselliste verändert: %d Einträge", len(list))
	}
	if _, err := s.Signers(); err == nil {
		t.Error("Signers darf keine privaten Schlüssel herausgeben")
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
	a.Approver = ApproverFunc(func(Request) error { return errors.New("nein") })
	_, _ = s.Sign(ed.PublicKey(), authData([]byte("sid"), "git", ed.PublicKey(), nil))
	if len(events) != 2 || events[0].Err != nil || events[0].Alg != ssh.KeyAlgoED25519 || events[1].Err == nil {
		t.Fatalf("Audit: %+v", events)
	}
	_, _ = s.Sign(ed.PublicKey(), []byte("SSHSIG-commit"))
	if len(events) != 3 || !errors.Is(events[2].Err, ErrNotAuthRequest) || events[2].Request.Comment != "ed" {
		t.Fatalf("abgelehnte Commit-Signatur nicht im Audit: %+v", events)
	}
}

func TestExtensionsUnsupported(t *testing.T) {
	s, _ := newSession(t, AllowAll{}, newEd25519(t))
	for _, ext := range []string{"query", "foo@example.com"} {
		if _, err := s.Extension(ext, nil); !errors.Is(err, sshagent.ErrExtensionUnsupported) {
			t.Errorf("%s: %v, erwartet ErrExtensionUnsupported", ext, err)
		}
	}
}
