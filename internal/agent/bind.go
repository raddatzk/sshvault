package agent

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// session-bind@openssh.com und Prüfung der zu signierenden Daten (DESIGN.md, M3).
//
// OpenSSH (ab 8.9) bindet jede Agent-Verbindung an eine SSH-Sitzung: Es schickt den
// Host-Key des Servers, die Session-ID und die Signatur des Servers über die Session-ID.
// Der Agent prüft die Signatur, merkt sich Host und Session und signiert danach nur
// Anmeldungen genau dieser Sitzung. Datei- und Commit-Signaturen (SSHSIG) und beliebige
// andere Daten lehnt er ab.

var (
	ErrForwarded      = errors.New("sshvault: weitergeleitete Agent-Verbindung, Signatur verweigert")
	ErrNotAuthRequest = errors.New("sshvault: nur SSH-Anmeldungen werden signiert")
)

const (
	extSessionBind           = "session-bind@openssh.com"
	methodPublicKey          = "publickey"
	methodPublicKeyHostbound = "publickey-hostbound-v00@openssh.com"
	msgUserAuthRequest       = 50
)

type sessionBinding struct {
	hostKey   ssh.PublicKey
	sessionID []byte
}

func (s *session) handleSessionBind(contents []byte) error {
	var msg struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}
	if err := ssh.Unmarshal(contents, &msg); err != nil {
		return fmt.Errorf("session-bind unlesbar: %w", err)
	}
	hostKey, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return fmt.Errorf("session-bind: Host-Key: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(msg.Signature, &sig); err != nil {
		return fmt.Errorf("session-bind: Signatur: %w", err)
	}
	if err := hostKey.Verify(msg.SessionID, &sig); err != nil {
		return fmt.Errorf("session-bind: Host-Signatur ungültig: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if msg.Forwarding {
		// Kein Agent-Forwarding in Version 1: Verbindung für Signaturen sperren.
		s.forwarded = true
		return ErrForwarded
	}
	if s.binding != nil {
		return errors.New("session-bind: Verbindung ist schon gebunden")
	}
	s.binding = &sessionBinding{hostKey: hostKey, sessionID: msg.SessionID}
	s.log.Debug("session-bind", "host", ssh.FingerprintSHA256(hostKey))
	return nil
}

// authRequest sind die Felder einer publickey-Anmeldung (RFC 4252 §7).
type authRequest struct {
	SessionID []byte
	Type      [1]byte
	User      string
	Service   string
	Method    string
	HasSig    bool
	Algo      string
	PubKey    []byte
	Rest      []byte `ssh:"rest"`
}

// checkAuthData prüft, dass data eine Anmeldung mit key ist, passend zur gebundenen Sitzung.
// Liefert Host-Key (nil, wenn der Client kein session-bind geschickt hat) und Benutzername.
func (s *session) checkAuthData(key ssh.PublicKey, data []byte) (ssh.PublicKey, string, error) {
	s.mu.Lock()
	forwarded, binding := s.forwarded, s.binding
	s.mu.Unlock()
	if forwarded {
		return nil, "", ErrForwarded
	}
	if bytes.HasPrefix(data, []byte("SSHSIG")) {
		return nil, "", fmt.Errorf("%w (SSHSIG: Datei- oder Commit-Signatur)", ErrNotAuthRequest)
	}
	var req authRequest
	if err := ssh.Unmarshal(data, &req); err != nil {
		return nil, "", fmt.Errorf("%w (%v)", ErrNotAuthRequest, err)
	}
	if req.Type[0] != msgUserAuthRequest || !req.HasSig || req.Service != "ssh-connection" {
		return nil, "", fmt.Errorf("%w (keine publickey-Anmeldung)", ErrNotAuthRequest)
	}
	if !bytes.Equal(req.PubKey, key.Marshal()) {
		return nil, "", fmt.Errorf("%w (Schlüssel in den Daten ist nicht der angefragte)", ErrNotAuthRequest)
	}
	var hostInData ssh.PublicKey
	switch req.Method {
	case methodPublicKey:
		if len(req.Rest) != 0 {
			return nil, "", fmt.Errorf("%w (Daten nach der Anmeldung)", ErrNotAuthRequest)
		}
	case methodPublicKeyHostbound:
		var h struct {
			HostKey []byte
		}
		if err := ssh.Unmarshal(req.Rest, &h); err != nil {
			return nil, "", fmt.Errorf("%w (hostbound: %v)", ErrNotAuthRequest, err)
		}
		k, err := ssh.ParsePublicKey(h.HostKey)
		if err != nil {
			return nil, "", fmt.Errorf("%w (hostbound: %v)", ErrNotAuthRequest, err)
		}
		hostInData = k
	default:
		return nil, "", fmt.Errorf("%w (Methode %q)", ErrNotAuthRequest, req.Method)
	}

	if binding == nil {
		// Client ohne session-bind: Anmeldung erlaubt, Zielhost unbekannt. Ein Host-Key aus
		// hostbound-Daten ist hier nicht von einem Server bestätigt und wird nicht angezeigt.
		return nil, req.User, nil
	}
	if !bytes.Equal(req.SessionID, binding.sessionID) {
		return nil, "", fmt.Errorf("%w (andere Sitzung als per session-bind gebunden)", ErrNotAuthRequest)
	}
	if hostInData != nil && !bytes.Equal(hostInData.Marshal(), binding.hostKey.Marshal()) {
		return nil, "", fmt.Errorf("%w (anderer Host als per session-bind gebunden)", ErrNotAuthRequest)
	}
	return binding.hostKey, req.User, nil
}
