package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"sshvault/internal/agent"
)

// authData builds a minimal publickey user authentication (RFC 4252 §7), as the agent signs it.
func authData(key ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		SessionID []byte
		Type      [1]byte
		User      string
		Service   string
		Method    string
		HasSig    bool
		Algo      string
		PubKey    []byte
	}{[]byte("sid"), [1]byte{50}, "git", "ssh-connection", "publickey", true, key.Type(), key.Marshal()})
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// Unix socket paths are limited to 104 bytes on macOS; t.TempDir() is too long for that.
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

// startAgent starts a server with the keys and returns the socket path.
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
		t.Errorf("directory %v, want drwx------", m)
	}
	if m := mode(t, path); m.Perm() != 0o600 || m&os.ModeSocket == 0 {
		t.Errorf("socket %v, want srw-------", m)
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
		t.Errorf("directory %v, want 0700", m.Perm())
	}
}

func TestListenRejectsTooLongPath(t *testing.T) {
	dir := filepath.Join(shortDir(t), strings.Repeat("d", 100))
	_, err := Listen(filepath.Join(dir, "agent.sock"))
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("want an understandable error, got %v", err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("directory should not be created at all when the path is too long")
	}
}

func TestListenReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	old.Close() // socket file stays behind, nobody listening: like after a crash

	l, err := Listen(path)
	if err != nil {
		t.Fatalf("stale socket should be replaced: %v", err)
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
		t.Fatalf("second start: %v, want ErrAlreadyRunning", err)
	}
}

func TestListenRefusesNonSocketFile(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("a regular file at the socket path must not be replaced")
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me" {
		t.Fatal("file was changed")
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
	if _, err := client.Sign(s.PublicKey(), authData(s.PublicKey())); err != nil {
		t.Fatal(err)
	}
	if seen.UID != os.Getuid() || seen.PID != os.Getpid() {
		t.Errorf("peer %+v, want UID %d PID %d", seen, os.Getuid(), os.Getpid())
	}
	// The audit token (for the code signing check of control socket peers) holds the PID too:
	// audit_token_t.val[5].
	if len(seen.Token) != 32 || int(binary.LittleEndian.Uint32(seen.Token[20:24])) != os.Getpid() {
		t.Errorf("audit token %x does not carry this process's PID %d", seen.Token, os.Getpid())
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
		t.Fatalf("foreign UID got %d keys", len(keys))
	}
}

func TestServeRefusesAddOverProtocol(t *testing.T) {
	path := startAgent(t, &Server{}, signer(t, false))
	client, _ := dialAgent(t, path)

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := client.Add(sshagent.AddedKey{PrivateKey: priv}); err == nil {
		t.Fatal("ADD_IDENTITY must be refused")
	}
	if err := client.RemoveAll(); err == nil {
		t.Fatal("REMOVE_ALL_IDENTITIES must be refused")
	}
	keys, err := client.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("List after refused changes: %d keys, %v", len(keys), err)
	}
}

// TestSSHLoginThroughAgent: real SSH handshake against an x/crypto/ssh test server,
// client authentication through the agent socket (like ssh with IdentityAgent).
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
		{"unknown key", other.PublicKey(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _, _ := sshTestServer(t, tc.authorized)
			client, _ := dialAgent(t, path)
			conn, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
				User:            "git",
				Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(client.Signers)},
				HostKeyCallback: ssh.InsecureIgnoreHostKey(),
				Timeout:         5 * time.Second,
			})
			if tc.wantOK != (err == nil) {
				t.Fatalf("login: %v, want success=%v", err, tc.wantOK)
			}
			if err == nil {
				conn.Close()
			}
		})
	}
}

// sshTestServer accepts exactly one key. RSA only with rsa-sha2-*, not with SHA-1:
// a successful RSA login thus proves that the agent honours the hash flags.
// Returns address, host key and a channel reporting every successful login.
func sshTestServer(t *testing.T, authorized ssh.PublicKey) (string, ssh.PublicKey, chan string) {
	t.Helper()
	logins := make(chan string, 4)
	hostKey := signer(t, false)
	cfg := &ssh.ServerConfig{
		PublicKeyAuthAlgorithms: []string{
			ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
			ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		},
		AuthLogCallback: func(c ssh.ConnMetadata, method string, err error) {
			if method == "publickey" && err == nil {
				logins <- c.User()
			}
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			offeredMu.Lock()
			offered = append(offered, ssh.FingerprintSHA256(key))
			offeredMu.Unlock()
			if string(key.Marshal()) == string(authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("not authorized")
		},
	}
	cfg.AddHostKey(hostKey)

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
	return l.Addr().String(), hostKey.PublicKey(), logins
}

// TestOpenSSHClientThroughAgent: the real ssh client (with session-bind) logs in through
// the agent socket. Proves that OpenSSH's session-bind and login data pass the checks
// and that the target host reaches the approval.
// offered records every public key a test server was asked about (all tests, in order).
var (
	offeredMu sync.Mutex
	offered   []string
)

func offeredKeys() []string {
	offeredMu.Lock()
	defer offeredMu.Unlock()
	return append([]string(nil), offered...)
}

// TestOpenSSHGetsOnlyKeysForTheHost: OpenSSH sends session-bind before it asks for the key
// list, so the agent offers only the keys restricted to this host. The unrestricted decoy key
// comes first in the vault but must never be shown to the server.
func TestOpenSSHGetsOnlyKeysForTheHost(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh in PATH")
	}
	decoy, scoped := signer(t, false), signer(t, false)
	addr, hostKey, logins := sshTestServer(t, scoped.PublicKey())
	keys := agent.NewMemoryKeys()
	keys.AddEntry(decoy, agent.Entry{Comment: "decoy"})
	keys.AddEntry(scoped, agent.Entry{Comment: "scoped", Hosts: []string{ssh.FingerprintSHA256(hostKey)}})
	srv := &Server{Agent: agent.New(keys, agent.AllowAll{}, quiet)}
	sock := startAgent(t, srv)

	before := len(offeredKeys())
	host, port, _ := net.SplitHostPort(addr)
	cmd := exec.Command(sshPath, "-F", "/dev/null", "-o", "IdentityAgent="+sock,
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-p", port, "git@"+host, "true")
	out, _ := cmd.CombinedOutput()
	select {
	case <-logins:
	case <-time.After(5 * time.Second):
		t.Fatalf("no login; ssh says:\n%s", out)
	}
	for _, fp := range offeredKeys()[before:] {
		if fp == ssh.FingerprintSHA256(decoy.PublicKey()) {
			t.Fatal("the decoy key was offered: session-bind did not arrive before the key list")
		}
	}
}

func TestOpenSSHClientThroughAgent(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh in PATH")
	}
	key := signer(t, false)
	var seen []agent.Request
	srv := &Server{}
	keys := agent.NewMemoryKeys()
	keys.Add(key, "test")
	srv.Agent = agent.New(keys, agent.ApproverFunc(func(r agent.Request) error {
		seen = append(seen, r)
		return nil
	}), quiet)
	sock := startAgent(t, srv)

	addr, hostKey, logins := sshTestServer(t, key.PublicKey())
	host, port, _ := net.SplitHostPort(addr)
	pubFile := filepath.Join(shortDir(t), "id.pub")
	os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(key.PublicKey()), 0o600)

	cmd := exec.Command(sshPath, "-F", "/dev/null",
		"-o", "IdentityAgent="+sock, "-o", "IdentitiesOnly=yes", "-o", "IdentityFile="+pubFile,
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-p", port, "git@"+host, "true")
	out, _ := cmd.CombinedOutput() // channel is rejected, exit code irrelevant; what counts is the login

	select {
	case user := <-logins:
		if user != "git" {
			t.Fatalf("logged in as %q", user)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no login through the agent; ssh says:\n%s", out)
	}
	if len(seen) != 1 {
		t.Fatalf("%d approvals, want 1", len(seen))
	}
	if seen[0].HostKey == nil || string(seen[0].HostKey.Marshal()) != string(hostKey.Marshal()) {
		t.Fatal("target host from session-bind did not reach the approval")
	}
	if seen[0].User != "git" {
		t.Errorf("user %q", seen[0].User)
	}
}
