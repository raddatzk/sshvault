// Package agent implements the sshvault SSH agent (DESIGN.md, “Agent Protocol & Approval”).
//
// The agent only handles REQUEST_IDENTITIES and SIGN_REQUEST. It refuses adding, removing and
// locking keys as well as handing out private keys; keys only enter the vault through the CLI.
// Every connection gets its own session, which knows who is at the other end (peer).
package agent

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrRefused: an operation sshvault never offers over the agent protocol.
var ErrRefused = errors.New("sshvault: not allowed over the agent protocol; manage keys only with the sshvault CLI")

// Peer is the process at the other end of the socket.
type Peer struct {
	UID   int
	PID   int
	Token []byte // audit token (LOCAL_PEERTOKEN) for a code signing check of the peer; may be nil
}

// Request describes a signature request for approval.
type Request struct {
	Peer        Peer
	Comment     string // name of the key in the vault
	Fingerprint string // of the key
	// HostKey is the target host confirmed via session-bind, nil if the client sends none.
	HostKey ssh.PublicKey
	User    string // user name on the target host
}

// Event reports the outcome of a signature request (log, notification).
type Event struct {
	Request Request
	Err     error  // nil = signed
	Alg     string // signature algorithm on success
}

// Approver decides on a signature. From M3 on: Touch ID via the Swift helper.
type Approver interface {
	Approve(Request) error
}

// ApproverFunc turns a function into an Approver.
type ApproverFunc func(Request) error

func (f ApproverFunc) Approve(r Request) error { return f(r) }

// AllowAll approves every signature. Only for M1 and tests.
type AllowAll struct{}

func (AllowAll) Approve(Request) error { return nil }

// Entry is an offered public key.
type Entry struct {
	ID        string
	PublicKey ssh.PublicKey
	Comment   string
	// Hosts restricts the key to these hosts (patterns or SHA256: host key fingerprints).
	// Empty = any host.
	Hosts []string
}

// Keys provides the keys. M1: in memory; from M2 on: from the vault.
//
// Lookup and decryption are separate so that approval sits in between:
// Lookup needs no unlocking, Signer is called only after approval.
type Keys interface {
	List() ([]Entry, error)
	// Lookup finds the entry for pub without unlocking, or returns ErrUnknownKey.
	Lookup(pub ssh.PublicKey) (Entry, error)
	// Signer decrypts the entry. release discards the plaintext as well as possible.
	Signer(e Entry) (signer ssh.Signer, release func(), err error)
}

var ErrUnknownKey = errors.New("sshvault: key not in the vault")

// Agent holds what all connections share.
type Agent struct {
	Keys     Keys
	Approver Approver
	Log      *slog.Logger
	// Audit receives every signature request that reached approval, with its outcome. Optional.
	Audit func(Event)
	// HostNames maps a host key to its names (known_hosts). Optional; without it only
	// SHA256: fingerprint patterns can match.
	HostNames func(ssh.PublicKey) []string
}

func New(keys Keys, approver Approver, log *slog.Logger) *Agent {
	return &Agent{Keys: keys, Approver: approver, Log: log}
}

// Session returns the agent for a single connection.
func (a *Agent) Session(peer Peer) sshagent.ExtendedAgent {
	return &session{agent: a, peer: peer, log: a.Log.With("pid", peer.PID)}
}

type session struct {
	agent *Agent
	peer  Peer
	log   *slog.Logger

	mu        sync.Mutex
	binding   *sessionBinding
	forwarded bool
}

func (s *session) List() ([]*sshagent.Key, error) {
	entries, err := s.agent.Keys.List()
	if err != nil {
		return nil, err
	}
	entries = s.offerFor(entries)
	keys := make([]*sshagent.Key, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, &sshagent.Key{
			Format:  e.PublicKey.Type(),
			Blob:    e.PublicKey.Marshal(),
			Comment: e.Comment,
		})
	}
	s.log.Debug("list", "keys", len(keys))
	return keys, nil
}

func (s *session) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(key, data, 0)
}

func (s *session) SignWithFlags(key ssh.PublicKey, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	fp := ssh.FingerprintSHA256(key)
	hostKey, user, err := s.checkAuthData(key, data)
	if err != nil {
		s.log.Warn("sign refused", "key", fp, "err", err)
		if s.agent.Audit != nil {
			// Attempts such as commit signatures belong in the log too: who tried it?
			entry, _ := s.agent.Keys.Lookup(key)
			s.agent.Audit(Event{Request: Request{Peer: s.peer, Comment: entry.Comment, Fingerprint: fp}, Err: err})
		}
		return nil, err
	}
	entry, err := s.agent.Keys.Lookup(key)
	if err != nil {
		s.log.Info("sign refused", "key", fp, "err", err)
		return nil, err
	}
	req := Request{Peer: s.peer, Comment: entry.Comment, Fingerprint: fp, HostKey: hostKey, User: user}
	var sig *ssh.Signature
	if len(entry.Hosts) > 0 && (hostKey == nil || !HostMatches(entry.Hosts, s.hostNames(hostKey), ssh.FingerprintSHA256(hostKey))) {
		// Key restricted to other hosts: refuse before any dialog.
		err = fmt.Errorf("%w: “%s” is restricted to %s", ErrHostNotAllowed, entry.Comment, strings.Join(entry.Hosts, ", "))
		s.log.Warn("sign refused", "key", fp, "comment", entry.Comment, "err", err)
	} else {
		sig, err = s.approveAndSign(req, entry, data, flags)
	}
	if s.agent.Audit != nil {
		ev := Event{Request: req, Err: err}
		if sig != nil {
			ev.Alg = sig.Format
		}
		s.agent.Audit(ev)
	}
	return sig, err
}

func (s *session) approveAndSign(req Request, entry Entry, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if err := s.agent.Approver.Approve(req); err != nil {
		s.log.Info("sign not approved", "key", req.Fingerprint, "comment", entry.Comment, "err", err)
		return nil, err
	}
	signer, release, err := s.agent.Keys.Signer(entry)
	if err != nil {
		s.log.Warn("key not readable", "key", req.Fingerprint, "comment", entry.Comment, "err", err)
		return nil, err
	}
	defer release()
	sig, err := sign(signer, data, flags)
	if err != nil {
		s.log.Warn("sign failed", "key", req.Fingerprint, "err", err)
		return nil, err
	}
	host := "unknown"
	if req.HostKey != nil {
		host = ssh.FingerprintSHA256(req.HostKey)
	}
	s.log.Info("sign", "key", req.Fingerprint, "comment", entry.Comment, "host", host, "user", req.User, "alg", sig.Format)
	return sig, nil
}

// sign picks the hash for RSA according to the flags in the request (rsa-sha2-256/-512).
func sign(signer ssh.Signer, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if flags == 0 {
		return signer.Sign(rand.Reader, data)
	}
	algSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("sshvault: %T does not support choosing an algorithm", signer)
	}
	switch flags {
	case sshagent.SignatureFlagRsaSha256:
		return algSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA256)
	case sshagent.SignatureFlagRsaSha512:
		return algSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	default:
		return nil, fmt.Errorf("sshvault: unsupported signature flags %d", flags)
	}
}

func (s *session) refuse(op string) error {
	s.log.Warn("refused", "op", op)
	return ErrRefused
}

func (s *session) Add(sshagent.AddedKey) error    { return s.refuse("add") }
func (s *session) Remove(ssh.PublicKey) error     { return s.refuse("remove") }
func (s *session) RemoveAll() error               { return s.refuse("remove-all") }
func (s *session) Lock([]byte) error              { return s.refuse("lock") }
func (s *session) Unlock([]byte) error            { return s.refuse("unlock") }
func (s *session) Signers() ([]ssh.Signer, error) { return nil, ErrRefused }

// Extension: x/crypto passes extensions through raw; the agent handles session-bind@openssh.com
// itself (bind.go), all others are unsupported.
func (s *session) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType == extSessionBind {
		if err := s.handleSessionBind(contents); err != nil {
			s.log.Warn("session-bind refused", "err", err)
			return nil, err
		}
		return nil, nil
	}
	s.log.Debug("extension", "type", extensionType, "bytes", len(contents))
	return nil, sshagent.ErrExtensionUnsupported
}
