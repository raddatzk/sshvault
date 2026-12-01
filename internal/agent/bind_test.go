package agent

import (
	"crypto/rand"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

// bindMsg baut den Inhalt von session-bind@openssh.com wie OpenSSH (PROTOCOL.agent):
// Host-Key, Session-ID, Signatur des Hosts über die Session-ID, Forwarding-Flag.
func bindMsg(t *testing.T, host ssh.Signer, sessionID []byte, forwarding bool) []byte {
	t.Helper()
	sig, err := host.Sign(rand.Reader, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{host.PublicKey().Marshal(), sessionID, ssh.Marshal(sig), forwarding})
}

// authData baut die Daten, die ein SSH-Client für die publickey-Anmeldung signieren lässt
// (RFC 4252 §7; mit hostKey die OpenSSH-Variante publickey-hostbound-v00).
func authData(sessionID []byte, user string, key ssh.PublicKey, hostKey ssh.PublicKey) []byte {
	method := "publickey"
	var rest []byte
	if hostKey != nil {
		method = "publickey-hostbound-v00@openssh.com"
		rest = ssh.Marshal(struct{ H []byte }{hostKey.Marshal()})
	}
	return append(ssh.Marshal(struct {
		SessionID []byte
		Type      [1]byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
	}{sessionID, [1]byte{50}, user, "ssh-connection", method, true, key.Type(), key.Marshal()}), rest...)
}

func bound(t *testing.T, approver Approver, signers ...ssh.Signer) (*session, ssh.Signer, []byte) {
	t.Helper()
	s, _ := newSession(t, approver, signers...)
	host := newEd25519(t)
	sid := []byte("session-id-0123456789abcdef0123456789abcdef")
	if _, err := s.Extension("session-bind@openssh.com", bindMsg(t, host, sid, false)); err != nil {
		t.Fatalf("session-bind: %v", err)
	}
	return s.(*session), host, sid
}

func TestSessionBindRecordsHost(t *testing.T) {
	ed := newEd25519(t)
	rec := &recordingApprover{}
	s, host, sid := bound(t, rec, ed)

	if _, err := s.Sign(ed.PublicKey(), authData(sid, "git", ed.PublicKey(), host.PublicKey())); err != nil {
		t.Fatal(err)
	}
	req := rec.requests[0]
	if req.HostKey == nil || string(req.HostKey.Marshal()) != string(host.PublicKey().Marshal()) {
		t.Fatal("Freigabe kennt den Zielhost nicht")
	}
	if req.User != "git" {
		t.Errorf("Request: %+v", req)
	}
}

func TestSessionBindRejectsBadSignature(t *testing.T) {
	s, _ := newSession(t, AllowAll{}, newEd25519(t))
	msg := bindMsg(t, newEd25519(t), []byte("sid"), false)
	msg[len(msg)-5] ^= 1 // Signatur verfälschen
	if _, err := s.Extension("session-bind@openssh.com", msg); err == nil {
		t.Fatal("session-bind mit ungültiger Host-Signatur muss scheitern")
	}
	if _, err := s.Extension("session-bind@openssh.com", []byte("kaputt")); err == nil {
		t.Fatal("unlesbares session-bind muss scheitern")
	}
}

func TestSessionBindOnlyOnce(t *testing.T) {
	s, _, _ := bound(t, AllowAll{}, newEd25519(t))
	if _, err := s.Extension("session-bind@openssh.com", bindMsg(t, newEd25519(t), []byte("other"), false)); err == nil {
		t.Fatal("zweites session-bind auf derselben Verbindung muss scheitern")
	}
}

func TestForwardedConnectionCannotSign(t *testing.T) {
	ed := newEd25519(t)
	rec := &recordingApprover{}
	s, _ := newSession(t, rec, ed)
	host := newEd25519(t)
	sid := []byte("sid-forwarded")
	_, _ = s.Extension("session-bind@openssh.com", bindMsg(t, host, sid, true))
	if _, err := s.Sign(ed.PublicKey(), authData(sid, "git", ed.PublicKey(), nil)); !errors.Is(err, ErrForwarded) {
		t.Fatalf("weitergeleitete Verbindung: %v, erwartet ErrForwarded", err)
	}
	if len(rec.requests) != 0 {
		t.Fatal("für weitergeleitete Anfragen darf kein Dialog erscheinen")
	}
}

func TestSignRequiresMatchingSession(t *testing.T) {
	ed := newEd25519(t)
	s, host, sid := bound(t, AllowAll{}, ed)
	cases := map[string][]byte{
		"andere Session-ID":        authData([]byte("fremd"), "git", ed.PublicKey(), nil),
		"anderer Host (hostbound)": authData(sid, "git", ed.PublicKey(), newEd25519(t).PublicKey()),
		"anderer Schlüssel":        authData(sid, "git", newEd25519(t).PublicKey(), host.PublicKey()),
	}
	for name, data := range cases {
		if _, err := s.Sign(ed.PublicKey(), data); !errors.Is(err, ErrNotAuthRequest) {
			t.Errorf("%s: %v, erwartet ErrNotAuthRequest", name, err)
		}
	}
	if _, err := s.Sign(ed.PublicKey(), authData(sid, "git", ed.PublicKey(), host.PublicKey())); err != nil {
		t.Errorf("passende Anfrage: %v", err)
	}
}

func TestSignRefusesNonAuthData(t *testing.T) {
	ed := newEd25519(t)
	rec := &recordingApprover{}
	s, _ := newSession(t, rec, ed)
	cases := map[string][]byte{
		"SSHSIG (git commit -S)": append([]byte("SSHSIG"), ssh.Marshal(struct{ N, R, H string }{"git", "", "sha512"})...),
		"beliebige Daten":        []byte("bitte signieren"),
		"leer":                   nil,
	}
	for name, data := range cases {
		if _, err := s.Sign(ed.PublicKey(), data); !errors.Is(err, ErrNotAuthRequest) {
			t.Errorf("%s: %v, erwartet ErrNotAuthRequest", name, err)
		}
	}
	if len(rec.requests) != 0 {
		t.Fatal("für abgelehnte Daten darf kein Dialog erscheinen")
	}
}

// Clients ohne session-bind (ältere OpenSSH, x/crypto) dürfen sich anmelden; der Host ist dann unbekannt.
func TestUnboundAuthAllowedWithUnknownHost(t *testing.T) {
	ed := newEd25519(t)
	rec := &recordingApprover{}
	s, _ := newSession(t, rec, ed)
	if _, err := s.Sign(ed.PublicKey(), authData([]byte("sid"), "deploy", ed.PublicKey(), nil)); err != nil {
		t.Fatal(err)
	}
	if rec.requests[0].HostKey != nil || rec.requests[0].User != "deploy" {
		t.Fatalf("Request: %+v", rec.requests[0])
	}
}
