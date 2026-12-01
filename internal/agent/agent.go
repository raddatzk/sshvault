// Package agent implementiert den SSH-Agent von sshvault (DESIGN.md, „Agent-Protokoll & Freigabe“).
//
// Der Agent beherrscht nur REQUEST_IDENTITIES und SIGN_REQUEST. Schlüssel hinzufügen, entfernen,
// sperren und private Schlüssel herausgeben lehnt er ab; Schlüssel kommen nur über die CLI in den Tresor.
// Jede Verbindung bekommt eine eigene Session, die weiß, wer am anderen Ende sitzt (Peer).
package agent

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// ErrRefused: Operation, die sshvault über das Agent-Protokoll grundsätzlich nicht anbietet.
var ErrRefused = errors.New("sshvault: über das Agent-Protokoll nicht erlaubt; Schlüssel nur über die sshvault-CLI verwalten")

// Peer ist der Prozess am anderen Ende des Sockets.
type Peer struct {
	UID int
	PID int
}

// Request beschreibt eine Signaturanfrage für die Freigabe.
type Request struct {
	Peer        Peer
	Comment     string // Name des Schlüssels im Tresor
	Fingerprint string // des Schlüssels
	// HostKey ist der per session-bind bestätigte Zielhost, nil wenn der Client keinen schickt.
	HostKey ssh.PublicKey
	User    string // Benutzername auf dem Zielhost
}

// Event meldet das Ergebnis einer Signaturanfrage (Log, Mitteilung).
type Event struct {
	Request Request
	Err     error  // nil = signiert
	Alg     string // Signaturalgorithmus bei Erfolg
}

// Approver entscheidet über eine Signatur. Ab M3: Touch ID über den Swift-Helfer.
type Approver interface {
	Approve(Request) error
}

// ApproverFunc macht aus einer Funktion einen Approver.
type ApproverFunc func(Request) error

func (f ApproverFunc) Approve(r Request) error { return f(r) }

// AllowAll gibt jede Signatur frei. Nur für M1 und Tests.
type AllowAll struct{}

func (AllowAll) Approve(Request) error { return nil }

// Entry ist ein angebotener öffentlicher Schlüssel.
type Entry struct {
	ID        string
	PublicKey ssh.PublicKey
	Comment   string
}

// Keys liefert die Schlüssel. M1: im Speicher; ab M2: aus dem Tresor.
//
// Nachschlagen und Entschlüsseln sind getrennt, damit die Freigabe dazwischen liegt:
// Lookup braucht kein Entsperren, Signer erst nach der Freigabe.
type Keys interface {
	List() ([]Entry, error)
	// Lookup findet den Eintrag zu pub, ohne zu entsperren, oder liefert ErrUnknownKey.
	Lookup(pub ssh.PublicKey) (Entry, error)
	// Signer entschlüsselt den Eintrag. release verwirft den Klartext so gut wie möglich.
	Signer(e Entry) (signer ssh.Signer, release func(), err error)
}

var ErrUnknownKey = errors.New("sshvault: Schlüssel nicht im Tresor")

// Agent hält, was alle Verbindungen teilen.
type Agent struct {
	Keys     Keys
	Approver Approver
	Log      *slog.Logger
	// Audit erhält jede Signaturanfrage, die bis zur Freigabe kam, mit Ergebnis. Optional.
	Audit func(Event)
}

func New(keys Keys, approver Approver, log *slog.Logger) *Agent {
	return &Agent{Keys: keys, Approver: approver, Log: log}
}

// Session liefert den Agent für eine einzelne Verbindung.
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
		s.log.Warn("sign abgelehnt", "key", fp, "err", err)
		if s.agent.Audit != nil {
			// Auch Versuche, z. B. Commit-Signaturen, gehören ins Log: Wer hat es versucht?
			entry, _ := s.agent.Keys.Lookup(key)
			s.agent.Audit(Event{Request: Request{Peer: s.peer, Comment: entry.Comment, Fingerprint: fp}, Err: err})
		}
		return nil, err
	}
	entry, err := s.agent.Keys.Lookup(key)
	if err != nil {
		s.log.Info("sign abgelehnt", "key", fp, "err", err)
		return nil, err
	}
	req := Request{Peer: s.peer, Comment: entry.Comment, Fingerprint: fp, HostKey: hostKey, User: user}
	sig, err := s.approveAndSign(req, entry, data, flags)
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
		s.log.Info("sign nicht freigegeben", "key", req.Fingerprint, "comment", entry.Comment, "err", err)
		return nil, err
	}
	signer, release, err := s.agent.Keys.Signer(entry)
	if err != nil {
		s.log.Warn("Schlüssel nicht lesbar", "key", req.Fingerprint, "comment", entry.Comment, "err", err)
		return nil, err
	}
	defer release()
	sig, err := sign(signer, data, flags)
	if err != nil {
		s.log.Warn("sign fehlgeschlagen", "key", req.Fingerprint, "err", err)
		return nil, err
	}
	host := "unbekannt"
	if req.HostKey != nil {
		host = ssh.FingerprintSHA256(req.HostKey)
	}
	s.log.Info("sign", "key", req.Fingerprint, "comment", entry.Comment, "host", host, "user", req.User, "alg", sig.Format)
	return sig, nil
}

// sign wählt bei RSA den Hash nach den Flags aus der Anfrage (rsa-sha2-256/-512).
func sign(signer ssh.Signer, data []byte, flags sshagent.SignatureFlags) (*ssh.Signature, error) {
	if flags == 0 {
		return signer.Sign(rand.Reader, data)
	}
	algSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("sshvault: %T unterstützt keine Algorithmuswahl", signer)
	}
	switch flags {
	case sshagent.SignatureFlagRsaSha256:
		return algSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA256)
	case sshagent.SignatureFlagRsaSha512:
		return algSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	default:
		return nil, fmt.Errorf("sshvault: nicht unterstützte Signatur-Flags %d", flags)
	}
}

func (s *session) refuse(op string) error {
	s.log.Warn("abgelehnt", "op", op)
	return ErrRefused
}

func (s *session) Add(sshagent.AddedKey) error    { return s.refuse("add") }
func (s *session) Remove(ssh.PublicKey) error     { return s.refuse("remove") }
func (s *session) RemoveAll() error               { return s.refuse("remove-all") }
func (s *session) Lock([]byte) error              { return s.refuse("lock") }
func (s *session) Unlock([]byte) error            { return s.refuse("unlock") }
func (s *session) Signers() ([]ssh.Signer, error) { return nil, ErrRefused }

// Extension: x/crypto reicht Erweiterungen roh durch; session-bind@openssh.com wertet der
// Agent selbst aus (bind.go), alle anderen sind nicht unterstützt.
func (s *session) Extension(extensionType string, contents []byte) ([]byte, error) {
	if extensionType == extSessionBind {
		if err := s.handleSessionBind(contents); err != nil {
			s.log.Warn("session-bind abgelehnt", "err", err)
			return nil, err
		}
		return nil, nil
	}
	s.log.Debug("extension", "type", extensionType, "bytes", len(contents))
	return nil, sshagent.ErrExtensionUnsupported
}
