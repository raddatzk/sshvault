// Package server stellt den Agent auf einem Unix-Socket bereit (DESIGN.md, „Socket & Konfiguration“):
// Ordner 0700, Socket 0600, Verbindungen fremder UIDs werden sofort getrennt.
package server

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"

	sshagent "golang.org/x/crypto/ssh/agent"

	"sshvault/internal/agent"
)

// sockaddr_un.sun_path hat auf macOS 104 Byte inklusive abschließender Null.
const maxSocketPath = 103

var ErrAlreadyRunning = errors.New("sshvault: auf diesem Socket läuft bereits ein Agent")

// Listen legt den Socket an. Der Ordner wird mit 0700 angelegt oder darauf verschärft,
// der Socket bekommt 0600. Ein verwaister Socket (niemand lauscht) wird ersetzt,
// eine andere Datei am Pfad nie.
func Listen(path string) (net.Listener, error) {
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("sshvault: Socket-Pfad zu lang (%d Byte, macOS erlaubt %d): %s", len(path), maxSocketPath, path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Zwischen bind und chmod schützt der 0700-Ordner.
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func removeStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("sshvault: %s existiert und ist kein Socket", path)
	}
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return ErrAlreadyRunning
	}
	return os.Remove(path)
}

// Server nimmt Verbindungen an und bedient jede mit einer eigenen Agent-Session.
type Server struct {
	Agent *agent.Agent
	Log   *slog.Logger
	// PeerCred ermittelt UID und PID des Gegenübers; nil = PeerCredentials. Für Tests austauschbar.
	PeerCred func(*net.UnixConn) (agent.Peer, error)
}

// Serve läuft, bis l geschlossen wird, und liefert dann nil.
func (s *Server) Serve(l net.Listener) error {
	peerCred := s.PeerCred
	if peerCred == nil {
		peerCred = PeerCredentials
	}
	uid := os.Getuid()
	for {
		conn, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			s.Log.Warn("accept", "err", err)
			continue
		}
		go s.handle(conn, peerCred, uid)
	}
}

func (s *Server) handle(conn net.Conn, peerCred func(*net.UnixConn) (agent.Peer, error), uid int) {
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		s.Log.Warn("keine Unix-Verbindung, getrennt")
		return
	}
	peer, err := peerCred(uc)
	if errors.Is(err, syscall.ENOTCONN) {
		// Gegenüber hat schon wieder aufgelegt, z. B. die Prüfung „läuft bereits?“ eines Zweitstarts.
		s.Log.Debug("Verbindung sofort geschlossen")
		return
	}
	if err != nil {
		s.Log.Warn("Peer unbekannt, getrennt", "err", err)
		return
	}
	if peer.UID != uid {
		s.Log.Warn("fremde UID, getrennt", "uid", peer.UID, "pid", peer.PID)
		return
	}
	if err := sshagent.ServeAgent(s.Agent.Session(peer), conn); err != nil && !isEOF(err) {
		s.Log.Debug("Verbindung beendet", "pid", peer.PID, "err", err)
	}
}

func isEOF(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}
