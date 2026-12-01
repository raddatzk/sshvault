package agent

import (
	"crypto/rand"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

// bindMsg builds the contents of session-bind@openssh.com like OpenSSH (PROTOCOL.agent):
// host key, session ID, the host's signature over the session ID, forwarding flag.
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

// authData builds the data an SSH client has signed for publickey user authentication
// (RFC 4252 §7; with hostKey the OpenSSH variant publickey-hostbound-v00).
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
		t.Fatal("approval does not know the target host")
	}
	if req.User != "git" {
		t.Errorf("Request: %+v", req)
	}
}

func TestSessionBindRejectsBadSignature(t *testing.T) {
	s, _ := newSession(t, AllowAll{}, newEd25519(t))
	msg := bindMsg(t, newEd25519(t), []byte("sid"), false)
	msg[len(msg)-5] ^= 1 // corrupt the signature
	if _, err := s.Extension("session-bind@openssh.com", msg); err == nil {
		t.Fatal("session-bind with an invalid host signature must fail")
	}
	if _, err := s.Extension("session-bind@openssh.com", []byte("broken")); err == nil {
		t.Fatal("unreadable session-bind must fail")
	}
}

func TestSessionBindOnlyOnce(t *testing.T) {
	s, _, _ := bound(t, AllowAll{}, newEd25519(t))
	if _, err := s.Extension("session-bind@openssh.com", bindMsg(t, newEd25519(t), []byte("other"), false)); err == nil {
		t.Fatal("a second session-bind on the same connection must fail")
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
		t.Fatalf("forwarded connection: %v, want ErrForwarded", err)
	}
	if len(rec.requests) != 0 {
		t.Fatal("no dialog may appear for forwarded requests")
	}
}

func TestSignRequiresMatchingSession(t *testing.T) {
	ed := newEd25519(t)
	s, host, sid := bound(t, AllowAll{}, ed)
	cases := map[string][]byte{
		"other session ID":       authData([]byte("foreign"), "git", ed.PublicKey(), nil),
		"other host (hostbound)": authData(sid, "git", ed.PublicKey(), newEd25519(t).PublicKey()),
		"other key":              authData(sid, "git", newEd25519(t).PublicKey(), host.PublicKey()),
	}
	for name, data := range cases {
		if _, err := s.Sign(ed.PublicKey(), data); !errors.Is(err, ErrNotAuthRequest) {
			t.Errorf("%s: %v, want ErrNotAuthRequest", name, err)
		}
	}
	if _, err := s.Sign(ed.PublicKey(), authData(sid, "git", ed.PublicKey(), host.PublicKey())); err != nil {
		t.Errorf("matching request: %v", err)
	}
}

func TestSignRefusesNonAuthData(t *testing.T) {
	ed := newEd25519(t)
	rec := &recordingApprover{}
	s, _ := newSession(t, rec, ed)
	cases := map[string][]byte{
		"SSHSIG (git commit -S)": append([]byte("SSHSIG"), ssh.Marshal(struct{ N, R, H string }{"git", "", "sha512"})...),
		"arbitrary data":         []byte("please sign"),
		"empty":                  nil,
	}
	for name, data := range cases {
		if _, err := s.Sign(ed.PublicKey(), data); !errors.Is(err, ErrNotAuthRequest) {
			t.Errorf("%s: %v, want ErrNotAuthRequest", name, err)
		}
	}
	if len(rec.requests) != 0 {
		t.Fatal("no dialog may appear for refused data")
	}
}

// Clients without session-bind (older OpenSSH, x/crypto) may log in; the host is then unknown.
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
