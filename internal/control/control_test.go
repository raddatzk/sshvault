package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"sshvault/internal/agent"
	"sshvault/internal/approve"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fakeBackend struct {
	mu        sync.Mutex
	state     State
	locks     int
	reloadErr error
	reloads   int
}

func (b *fakeBackend) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

func (b *fakeBackend) Lock() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.locks++
	b.state.Unlocked = false
	b.state.Approvals = 0
}

func (b *fakeBackend) ReloadConfig() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reloads++
	return b.reloadErr
}

// shortDir: Unix socket paths are limited to 103 bytes on macOS, t.TempDir is too long.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "svc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func start(t *testing.T, b Backend, peer func(*net.UnixConn) (agent.Peer, error)) (string, *Hub) {
	t.Helper()
	path := filepath.Join(shortDir(t), "control.sock")
	hub := &Hub{}
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Backend: b, Hub: hub, Log: quiet, PeerCred: peer}
	go srv.Serve(l)
	t.Cleanup(func() { l.Close() })
	return path, hub
}

func TestStatusLockReload(t *testing.T) {
	b := &fakeBackend{state: State{Version: "v1", Unlocked: true, Approvals: 2}}
	path, _ := start(t, b, nil)

	st, err := Status(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "v1" || !st.Unlocked || st.Approvals != 2 {
		t.Fatalf("status: %+v", st)
	}
	st, err = Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Unlocked || st.Approvals != 0 || b.locks != 1 {
		t.Fatalf("after lock: %+v, locks %d", st, b.locks)
	}
	if _, err := Reload(path); err != nil || b.reloads != 1 {
		t.Fatalf("reload: %v, %d", err, b.reloads)
	}
	b.reloadErr = errors.New("config line 3: unknown setting")
	if _, err := Reload(path); err == nil || err.Error() != "config line 3: unknown setting" {
		t.Fatalf("reload error not passed on: %v", err)
	}
}

func TestNotRunning(t *testing.T) {
	_, err := Status(filepath.Join(shortDir(t), "control.sock"))
	if !errors.Is(err, ErrNotRunning) {
		t.Fatalf("err %v, want ErrNotRunning", err)
	}
}

func TestUnknownCommandAndGarbage(t *testing.T) {
	path, _ := start(t, &fakeBackend{}, nil)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	for _, line := range []string{`{"cmd":"sign"}`, `not json`} {
		c.Write([]byte(line + "\n"))
		raw, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var resp Response
		json.Unmarshal(raw, &resp)
		if resp.OK || resp.Error == "" {
			t.Fatalf("%s: %s", line, raw)
		}
	}
}

func TestForeignUIDIsDropped(t *testing.T) {
	b := &fakeBackend{}
	path, _ := start(t, b, func(*net.UnixConn) (agent.Peer, error) {
		return agent.Peer{UID: os.Getuid() + 1, PID: 1}, nil
	})
	if _, err := Lock(path); err == nil {
		t.Fatal("a foreign UID must get no answer")
	}
	if b.locks != 0 {
		t.Fatal("a foreign UID must not reach the backend")
	}
}

func TestEventsStartWithStateAndStream(t *testing.T) {
	b := &fakeBackend{state: State{Version: "v1", Unlocked: true}}
	path, hub := start(t, b, nil)
	events, closeFn, err := Subscribe(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()

	next := func() Event {
		t.Helper()
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("event stream closed")
			}
			return ev
		case <-time.After(2 * time.Second):
			t.Fatal("no event")
		}
		return Event{}
	}
	if ev := next(); ev.Type != "state" || ev.State == nil || !ev.State.Unlocked {
		t.Fatalf("first event: %+v", ev)
	}
	// The subscription is registered before the first event is sent, so nothing published
	// from here on is lost.
	hub.Publish(Event{Type: "signature", Signature: &approve.LogLine{Result: "signed", Key: "github"}})
	hub.Publish(Event{Type: "state", State: &State{Unlocked: false}})
	if ev := next(); ev.Type != "signature" || ev.Signature.Key != "github" {
		t.Fatalf("signature event: %+v", ev)
	}
	if ev := next(); ev.Type != "state" || ev.State.Unlocked {
		t.Fatalf("state event: %+v", ev)
	}
	closeFn()
	// After the client hung up the server drops the subscription.
	deadline := time.Now().Add(2 * time.Second)
	for hub.subscribers() > 0 && time.Now().Before(deadline) {
		hub.Publish(Event{Type: "state", State: &State{}})
		time.Sleep(10 * time.Millisecond)
	}
	if n := hub.subscribers(); n != 0 {
		t.Fatalf("%d subscribers left after the client closed", n)
	}
}

// A subscriber that does not read must not block Publish (and with it the agent).
func TestSlowSubscriberDoesNotBlock(t *testing.T) {
	hub := &Hub{}
	_, cancel := hub.Subscribe()
	defer cancel()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10*subscriberBuffer; i++ {
			hub.Publish(Event{Type: "state", State: &State{}})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on a subscriber that does not read")
	}
}

func TestLongRequestIsRejected(t *testing.T) {
	path, _ := start(t, &fakeBackend{}, nil)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	big := make([]byte, 64*1024)
	for i := range big {
		big[i] = 'a'
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(big)
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		// any answer is fine as long as the connection ends; read until EOF
		if _, err := io.ReadAll(c); err != nil {
			t.Fatalf("connection not closed after an oversized request: %v", err)
		}
	}
}

// M6.4: with a code signing check, an untrusted peer of the same UID gets no answer.
func TestVerifyRejectsUntrustedPeer(t *testing.T) {
	b := &fakeBackend{}
	path := filepath.Join(shortDir(t), "control.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	checked := make(chan int, 4)
	srv := &Server{Backend: b, Hub: &Hub{}, Log: quiet, Verify: func(p agent.Peer) error {
		checked <- p.PID
		return errors.New("not signed by the team")
	}}
	go srv.Serve(l)
	if _, err := Lock(path); err == nil {
		t.Fatal("an untrusted peer must get no answer")
	}
	if pid := <-checked; pid != os.Getpid() {
		t.Fatalf("checked pid %d", pid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.locks != 0 {
		t.Fatal("an untrusted peer reached the backend")
	}
}
