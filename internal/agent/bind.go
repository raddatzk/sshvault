package agent

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// session-bind@openssh.com and checking the data to be signed (DESIGN.md, M3).
//
// OpenSSH (8.9 and later) binds every agent connection to an SSH session: it sends the
// server's host key, the session ID and the server's signature over the session ID.
// The agent verifies the signature, remembers host and session and from then on only signs
// user authentications of exactly this session. It refuses file and commit signatures (SSHSIG)
// and any other data.

var (
	ErrForwarded      = errors.New("sshvault: forwarded agent connection, signature refused")
	ErrNotAuthRequest = errors.New("sshvault: only SSH logins are signed")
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
		return fmt.Errorf("session-bind unreadable: %w", err)
	}
	hostKey, err := ssh.ParsePublicKey(msg.HostKey)
	if err != nil {
		return fmt.Errorf("session-bind: host key: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(msg.Signature, &sig); err != nil {
		return fmt.Errorf("session-bind: signature: %w", err)
	}
	if err := hostKey.Verify(msg.SessionID, &sig); err != nil {
		return fmt.Errorf("session-bind: invalid host signature: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if msg.Forwarding {
		// No agent forwarding in version 1: block the connection for signatures.
		s.forwarded = true
		return ErrForwarded
	}
	if s.binding != nil {
		return errors.New("session-bind: connection is already bound")
	}
	s.binding = &sessionBinding{hostKey: hostKey, sessionID: msg.SessionID}
	s.log.Debug("session-bind", "host", ssh.FingerprintSHA256(hostKey))
	return nil
}

// authRequest holds the fields of a publickey user authentication (RFC 4252 §7).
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

// checkAuthData checks that data is a user authentication with key, matching the bound session.
// Returns the host key (nil if the client sent no session-bind) and the user name.
func (s *session) checkAuthData(key ssh.PublicKey, data []byte) (ssh.PublicKey, string, error) {
	s.mu.Lock()
	forwarded, binding := s.forwarded, s.binding
	s.mu.Unlock()
	if forwarded {
		return nil, "", ErrForwarded
	}
	if bytes.HasPrefix(data, []byte("SSHSIG")) {
		return nil, "", fmt.Errorf("%w (SSHSIG: file or commit signature)", ErrNotAuthRequest)
	}
	var req authRequest
	if err := ssh.Unmarshal(data, &req); err != nil {
		return nil, "", fmt.Errorf("%w (%v)", ErrNotAuthRequest, err)
	}
	if req.Type[0] != msgUserAuthRequest || !req.HasSig || req.Service != "ssh-connection" {
		return nil, "", fmt.Errorf("%w (not a publickey login)", ErrNotAuthRequest)
	}
	if !bytes.Equal(req.PubKey, key.Marshal()) {
		return nil, "", fmt.Errorf("%w (key in the data is not the requested one)", ErrNotAuthRequest)
	}
	var hostInData ssh.PublicKey
	switch req.Method {
	case methodPublicKey:
		if len(req.Rest) != 0 {
			return nil, "", fmt.Errorf("%w (data after the login request)", ErrNotAuthRequest)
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
		return nil, "", fmt.Errorf("%w (method %q)", ErrNotAuthRequest, req.Method)
	}

	if binding == nil {
		// Client without session-bind: login allowed, target host unknown. A host key from
		// hostbound data is not confirmed by a server here and is not shown.
		return nil, req.User, nil
	}
	if !bytes.Equal(req.SessionID, binding.sessionID) {
		return nil, "", fmt.Errorf("%w (different session than bound via session-bind)", ErrNotAuthRequest)
	}
	if hostInData != nil && !bytes.Equal(hostInData.Marshal(), binding.hostKey.Marshal()) {
		return nil, "", fmt.Errorf("%w (different host than bound via session-bind)", ErrNotAuthRequest)
	}
	return binding.hostKey, req.User, nil
}
