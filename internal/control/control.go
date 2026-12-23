// Package control is the control socket between the app and the agent (DESIGN.md, M6
// "Architecture"): control.sock (0600, same UID only), one JSON object per line.
//
//	→ {"cmd":"status"}         ← {"ok":true,"state":{…}}
//	→ {"cmd":"lock"}           ← {"ok":true,"state":{…}}   approvals and vault key dropped
//	→ {"cmd":"reload-config"}  ← {"ok":true,"state":{…}} or {"ok":false,"error":"…"}
//	→ {"cmd":"events"}         ← {"ok":true}, then one event per line until the client hangs up;
//	                              the first event is the current state
//
// The socket can never unlock, sign or export: everything it offers is either readable by
// the user anyway (state, sign.log) or only makes things safer (lock). Peers must have the same
// UID and, with a team-signed agent, be the sshvault app or CLI (Verify).
package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"sshvault/internal/agent"
	"sshvault/internal/approve"
	"sshvault/internal/server"
)

// State is the live state of the agent.
type State struct {
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	Since     string `json:"since"` // RFC 3339, agent start
	Socket    string `json:"socket"`
	Vault     string `json:"vault"`
	Unlocked  bool   `json:"unlocked"`  // vault key in memory
	SafeMode  bool   `json:"safe_mode"` // lock watcher not running: nothing is remembered
	Approvals int    `json:"approvals"` // remembered approvals that have not expired
	// Active lists them, for the app (not a secret from the user's processes: sign.log tells as much).
	Active []approve.ActiveApproval `json:"active"`
}

// Event is one line of the events stream.
type Event struct {
	Type      string           `json:"type"` // "state", "signature" or "allow"
	State     *State           `json:"state,omitempty"`
	Signature *approve.LogLine `json:"signature,omitempty"`
	// Allow: the user chose "Customize…" in a notification; the app opens its sheet for this rule.
	Allow *approve.Criteria `json:"allow,omitempty"`
}

type Request struct {
	Cmd string `json:"cmd"`
}

type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	State *State `json:"state,omitempty"`
}

// Backend is the agent as the control socket sees it.
type Backend interface {
	State() State
	Lock()
	ReloadConfig() error
}

// maxRequest limits a request line; real requests are a few dozen bytes.
const maxRequest = 4096

// Listen creates control.sock with the same rules as the agent socket (directory 0700,
// socket 0600, stale socket replaced, a running agent never).
func Listen(path string) (net.Listener, error) { return server.Listen(path) }

type Server struct {
	Backend Backend
	Hub     *Hub
	Log     *slog.Logger
	// PeerCred determines UID and PID of the peer; nil = server.PeerCredentials.
	PeerCred func(*net.UnixConn) (agent.Peer, error)
	// Verify checks the peer beyond its UID (M6.4: code signature of the app or CLI);
	// nil = UID only. A peer that fails gets no answer.
	Verify func(agent.Peer) error
}

// Serve runs until l is closed and then returns nil.
func (s *Server) Serve(l net.Listener) error {
	peerCred := s.PeerCred
	if peerCred == nil {
		peerCred = server.PeerCredentials
	}
	uid := os.Getuid()
	for {
		conn, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			s.Log.Warn("control accept", "err", err)
			continue
		}
		go s.handle(conn, peerCred, uid)
	}
}

func (s *Server) handle(conn net.Conn, peerCred func(*net.UnixConn) (agent.Peer, error), uid int) {
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	peer, err := peerCred(uc)
	if err != nil {
		if !errors.Is(err, syscall.ENOTCONN) {
			s.Log.Warn("control: peer unknown, dropped", "err", err)
		}
		return
	}
	if peer.UID != uid {
		s.Log.Warn("control: foreign UID, dropped", "uid", peer.UID, "pid", peer.PID)
		return
	}
	if s.Verify != nil {
		if err := s.Verify(peer); err != nil {
			s.Log.Warn("control: peer not trusted, dropped", "pid", peer.PID, "err", err)
			return
		}
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 512), maxRequest)
	enc := json.NewEncoder(conn)
	for sc.Scan() {
		var req Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			enc.Encode(Response{Error: "invalid request"})
			continue
		}
		switch req.Cmd {
		case "status":
			st := s.Backend.State()
			enc.Encode(Response{OK: true, State: &st})
		case "lock":
			s.Backend.Lock()
			s.Log.Info("locked via control socket", "pid", peer.PID)
			st := s.Backend.State()
			s.Hub.Publish(Event{Type: "state", State: &st})
			enc.Encode(Response{OK: true, State: &st})
		case "reload-config":
			if err := s.Backend.ReloadConfig(); err != nil {
				enc.Encode(Response{Error: err.Error()})
				continue
			}
			s.Log.Info("config reloaded via control socket", "pid", peer.PID)
			st := s.Backend.State()
			s.Hub.Publish(Event{Type: "state", State: &st})
			enc.Encode(Response{OK: true, State: &st})
		case "events":
			s.stream(conn, enc)
			return
		default:
			enc.Encode(Response{Error: "unknown command " + printable(req.Cmd)})
		}
	}
}

// stream sends events until the client hangs up or stops reading.
func (s *Server) stream(conn net.Conn, enc *json.Encoder) {
	events, cancel := s.Hub.Subscribe()
	defer cancel()
	// Notices the client hanging up even while no events come (it sends nothing more).
	gone := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := conn.Read(buf); err != nil {
				close(gone)
				return
			}
		}
	}()
	st := s.Backend.State()
	if enc.Encode(Response{OK: true}) != nil || enc.Encode(Event{Type: "state", State: &st}) != nil {
		return
	}
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				return // dropped as too slow
			}
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if enc.Encode(ev) != nil {
				return
			}
		case <-gone:
			return
		}
	}
}

func printable(s string) string {
	if len(s) > 40 {
		s = s[:40]
	}
	out := []rune{}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = '?'
		}
		out = append(out, r)
	}
	return string(out)
}

// --- Hub

// subscriberBuffer events are queued per subscriber; a subscriber that falls further behind
// is dropped (its stream ends) instead of blocking the agent.
const subscriberBuffer = 64

type Hub struct {
	mu   sync.Mutex
	subs map[chan Event]struct{}
}

// Subscribe registers a subscriber; cancel removes it again.
func (h *Hub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, subscriberBuffer)
	h.mu.Lock()
	if h.subs == nil {
		h.subs = map[chan Event]struct{}{}
	}
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() { h.remove(ch) }
}

func (h *Hub) remove(ch chan Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
}

// Publish never blocks.
func (h *Hub) Publish(ev Event) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// WaitForSubscriber reports whether someone (the app) follows the events, waiting up to d.
func (h *Hub) WaitForSubscriber(d time.Duration) bool {
	for end := time.Now().Add(d); ; time.Sleep(50 * time.Millisecond) {
		if h.subscribers() > 0 {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}

func (h *Hub) subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// --- Client

// ErrNotRunning: no agent is listening on the control socket.
var ErrNotRunning = errors.New("sshvault: agent not running")

func dial(path string) (net.Conn, error) {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, ErrNotRunning
		}
		return nil, err
	}
	return c, nil
}

func call(path, cmd string) (State, error) {
	c, err := dial(path)
	if err != nil {
		return State{}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(c).Encode(Request{Cmd: cmd}); err != nil {
		return State{}, err
	}
	var resp Response
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&resp); err != nil {
		return State{}, err
	}
	if !resp.OK {
		return State{}, errors.New(resp.Error)
	}
	if resp.State == nil {
		return State{}, errors.New("sshvault: control socket: answer without state")
	}
	return *resp.State, nil
}

func Status(path string) (State, error) { return call(path, "status") }
func Lock(path string) (State, error)   { return call(path, "lock") }
func Reload(path string) (State, error) { return call(path, "reload-config") }

// Subscribe opens the events stream. The channel closes when the agent ends the stream;
// closeFn ends it from this side.
func Subscribe(path string) (<-chan Event, func(), error) {
	c, err := dial(path)
	if err != nil {
		return nil, nil, err
	}
	if err := json.NewEncoder(c).Encode(Request{Cmd: "events"}); err != nil {
		c.Close()
		return nil, nil, err
	}
	dec := json.NewDecoder(bufio.NewReader(c))
	var resp Response
	if err := dec.Decode(&resp); err != nil || !resp.OK {
		c.Close()
		if err == nil {
			err = errors.New(resp.Error)
		}
		return nil, nil, err
	}
	ch := make(chan Event)
	done := make(chan struct{})
	var once sync.Once
	closeFn := func() { once.Do(func() { close(done); c.Close() }) }
	go func() {
		defer close(ch)
		for {
			var ev Event
			if err := dec.Decode(&ev); err != nil {
				return
			}
			select {
			case ch <- ev:
			case <-done:
				return
			}
		}
	}()
	return ch, closeFn, nil
}
