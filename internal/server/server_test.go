package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"sshvault/internal/agent"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// Unix-Socket-Pfade sind auf macOS auf 104 Byte begrenzt; t.TempDir() ist dafür zu lang.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func signer(t *testing.T, rsaKey bool) ssh.Signer {
	t.Helper()
	var key any
	if rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		key = k
	} else {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = k
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// startAgent startet einen Server mit den Schlüsseln und liefert den Socket-Pfad.
func startAgent(t *testing.T, srv *Server, signers ...ssh.Signer) string {
	t.Helper()
	keys := agent.NewMemoryKeys()
	for _, s := range signers {
		keys.Add(s, "test")
	}
	if srv.Agent == nil {
		srv.Agent = agent.New(keys, agent.AllowAll{}, quiet)
	}
	if srv.Log == nil {
		srv.Log = quiet
	}
	path := filepath.Join(shortDir(t), "agent.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	t.Cleanup(func() {
		l.Close()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return path
}

func dialAgent(t *testing.T, path string) (sshagent.ExtendedAgent, net.Conn) {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return sshagent.NewClient(conn), conn
}

func TestListenCreatesPrivateDirAndSocket(t *testing.T) {
	dir := filepath.Join(shortDir(t), "sub")
	path := filepath.Join(dir, "agent.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if m := mode(t, dir); m.Perm() != 0o700 || !m.IsDir() {
		t.Errorf("Ordner %v, erwartet drwx------", m)
	}
	if m := mode(t, path); m.Perm() != 0o600 || m&os.ModeSocket == 0 {
		t.Errorf("Socket %v, erwartet srw-------", m)
	}
}

func TestListenTightensExistingDir(t *testing.T) {
	dir := shortDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if m := mode(t, dir); m.Perm() != 0o700 {
		t.Errorf("Ordner %v, erwartet 0700", m.Perm())
	}
}

func TestListenRejectsTooLongPath(t *testing.T) {
	dir := filepath.Join(shortDir(t), strings.Repeat("d", 100))
	_, err := Listen(filepath.Join(dir, "agent.sock"))
	if err == nil || !strings.Contains(err.Error(), "zu lang") {
		t.Fatalf("erwartet verständlichen Fehler, bekam %v", err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("Ordner sollte bei zu langem Pfad gar nicht angelegt werden")
	}
}

func TestListenReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	old.Close() // Socket-Datei bleibt liegen, niemand lauscht: wie nach einem Absturz

	l, err := Listen(path)
	if err != nil {
		t.Fatalf("verwaister Socket sollte ersetzt werden: %v", err)
	}
	l.Close()
}

func TestListenRefusesRunningAgent(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := Listen(path); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("zweiter Start: %v, erwartet ErrAlreadyRunning", err)
	}
}

func TestListenRefusesNonSocketFile(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("normale Datei am Socket-Pfad darf nicht ersetzt werden")
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me" {
		t.Fatal("Datei wurde verändert")
	}
}

func TestServeReportsRealPeer(t *testing.T) {
	var seen agent.Peer
	srv := &Server{}
	srv.Agent = agent.New(agent.NewMemoryKeys(), agent.ApproverFunc(func(r agent.Request) error {
		seen = r.Peer
		return nil
	}), quiet)
	s := signer(t, false)
	srv.Agent.Keys.(*agent.MemoryKeys).Add(s, "test")
	path := startAgent(t, srv)

	client, _ := dialAgent(t, path)
	if _, err := client.Sign(s.PublicKey(), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if seen.UID != os.Getuid() || seen.PID != os.Getpid() {
		t.Errorf("Peer %+v, erwartet UID %d PID %d", seen, os.Getuid(), os.Getpid())
	}
}

func TestServeRejectsForeignUID(t *testing.T) {
	srv := &Server{PeerCred: func(*net.UnixConn) (agent.Peer, error) {
		return agent.Peer{UID: os.Getuid() + 1, PID: 1}, nil
	}}
	path := startAgent(t, srv, signer(t, false))

	client, conn := dialAgent(t, path)
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if keys, err := client.List(); err == nil {
		t.Fatalf("fremde UID bekam %d Schlüssel", len(keys))
	}
}

func TestServeRefusesAddOverProtocol(t *testing.T) {
	path := startAgent(t, &Server{}, signer(t, false))
	client, _ := dialAgent(t, path)

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := client.Add(sshagent.AddedKey{PrivateKey: priv}); err == nil {
		t.Fatal("ADD_IDENTITY muss abgelehnt werden")
	}
	if err := client.RemoveAll(); err == nil {
		t.Fatal("REMOVE_ALL_IDENTITIES muss abgelehnt werden")
	}
	keys, err := client.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("List nach abgelehnten Änderungen: %d Schlüssel, %v", len(keys), err)
	}
}

// TestSSHLoginThroughAgent: echter SSH-Handshake gegen einen x/crypto/ssh-Testserver,
// Client-Authentisierung über den Agent-Socket (wie ssh mit IdentityAgent).
func TestSSHLoginThroughAgent(t *testing.T) {
	ed, rsaKey, other := signer(t, false), signer(t, true), signer(t, false)
	path := startAgent(t, &Server{}, ed, rsaKey)

	for _, tc := range []struct {
		name       string
		authorized ssh.PublicKey
		wantOK     bool
	}{
		{"ed25519", ed.PublicKey(), true},
		{"rsa-sha2", rsaKey.PublicKey(), true},
		{"unbekannter Schlüssel", other.PublicKey(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := sshTestServer(t, tc.authorized)
			client, _ := dialAgent(t, path)
			conn, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
				User:            "git",
				Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(client.Signers)},
				HostKeyCallback: ssh.InsecureIgnoreHostKey(),
				Timeout:         5 * time.Second,
			})
			if tc.wantOK != (err == nil) {
				t.Fatalf("Login: %v, erwartet Erfolg=%v", err, tc.wantOK)
			}
			if err == nil {
				conn.Close()
			}
		})
	}
}

// sshTestServer akzeptiert genau einen Schlüssel. RSA nur mit rsa-sha2-*, nicht mit SHA-1:
// ein erfolgreicher RSA-Login belegt damit, dass der Agent die Hash-Flags beachtet.
func sshTestServer(t *testing.T, authorized ssh.PublicKey) string {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PublicKeyAuthAlgorithms: []string{
			ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
			ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("nicht autorisiert")
		},
	}
	cfg.AddHostKey(signer(t, false))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "test")
				}
			}()
		}
	}()
	return l.Addr().String()
}
