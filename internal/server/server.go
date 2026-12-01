// Package server serves the agent on a Unix socket (DESIGN.md, “Socket & configuration”):
// directory 0700, socket 0600, connections from other UIDs are dropped immediately.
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

// sockaddr_un.sun_path has 104 bytes on macOS including the terminating null.
const maxSocketPath = 103

var ErrAlreadyRunning = errors.New("sshvault: an agent is already running on this socket")

// Listen creates the socket. The directory is created with 0700 or tightened to it,
// the socket gets 0600. A stale socket (nobody listening) is replaced,
// any other file at the path never is.
func Listen(path string) (net.Listener, error) {
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("sshvault: socket path too long (%d bytes, macOS allows %d): %s", len(path), maxSocketPath, path)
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
	// Between bind and chmod the 0700 directory protects the socket.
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
		return fmt.Errorf("sshvault: %s exists and is not a socket", path)
	}
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return ErrAlreadyRunning
	}
	return os.Remove(path)
}

// Server accepts connections and serves each with its own agent session.
type Server struct {
	Agent *agent.Agent
	Log   *slog.Logger
	// PeerCred determines UID and PID of the peer; nil = PeerCredentials. Replaceable for tests.
	PeerCred func(*net.UnixConn) (agent.Peer, error)
}

// Serve runs until l is closed and then returns nil.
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
		s.Log.Warn("not a Unix connection, dropped")
		return
	}
	peer, err := peerCred(uc)
	if errors.Is(err, syscall.ENOTCONN) {
		// The peer already hung up again, e.g. the “already running?” check of a second start.
		s.Log.Debug("connection closed immediately")
		return
	}
	if err != nil {
		s.Log.Warn("peer unknown, dropped", "err", err)
		return
	}
	if peer.UID != uid {
		s.Log.Warn("foreign UID, dropped", "uid", peer.UID, "pid", peer.PID)
		return
	}
	if err := sshagent.ServeAgent(s.Agent.Session(peer), conn); err != nil && !isEOF(err) {
		s.Log.Debug("connection ended", "pid", peer.PID, "err", err)
	}
}

func isEOF(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}
