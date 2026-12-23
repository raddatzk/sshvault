package control

import (
	"testing"
	"time"

	"sshvault/internal/approve"
)

func TestHubWaitForSubscriber(t *testing.T) {
	h := &Hub{}
	if h.WaitForSubscriber(50 * time.Millisecond) {
		t.Fatal("nobody subscribed")
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		h.Subscribe()
	}()
	if !h.WaitForSubscriber(5 * time.Second) {
		t.Fatal("subscriber not seen")
	}
}

func TestAllowEventReachesTheApp(t *testing.T) {
	path, hub := start(t, &fakeBackend{}, nil)
	events, closeFn, err := Subscribe(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	<-events // state
	hub.Publish(Event{Type: "allow", Allow: &approve.Criteria{Key: "github", Program: "git"}})
	select {
	case ev := <-events:
		if ev.Type != "allow" || ev.Allow == nil || ev.Allow.Key != "github" {
			t.Fatalf("event: %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
}
