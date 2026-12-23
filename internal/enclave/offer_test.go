package enclave

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// offerHelper answers a request on fd 3, waits a moment and then writes second (the click).
func offerHelper(t *testing.T, first, second string) string {
	dir := filepath.Join(t.TempDir(), "sshvault-se.app", "Contents", "MacOS")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "sshvault-se")
	script := "#!/bin/sh\nread -r req <&3\necho \"$req\" > \"$0.req\"\necho '" + first + "' >&3\nsleep 1\n"
	if second != "" {
		script += "echo '" + second + "' >&3\n"
	}
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNotifyActionsReportsTheClick(t *testing.T) {
	actions := []Action{{ID: "15m", Title: "Remember"}, {ID: "customize", Title: "Customize…"}}
	for _, c := range []struct{ second, want string }{
		{`{"action":"15m"}`, "15m"},
		{`{"action":"rm -rf"}`, ""}, // not offered
		{"", ""},                    // no click
	} {
		h := &Helper{Path: offerHelper(t, `{"ok":true}`, c.second), Timeout: 500 * time.Millisecond}
		start := time.Now()
		click, err := h.NotifyActions("", "signed", 30*time.Second, actions)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 900*time.Millisecond {
			t.Fatalf("waited %v for the click", d)
		}
		select {
		case got := <-click:
			if got != c.want {
				t.Fatalf("%q: click %q, want %q", c.second, got, c.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no end of the notification")
		}
		req, _ := os.ReadFile(h.Path + ".req")
		if !bytes.Contains(req, []byte(`"--remove-after","30.0","--actions",`)) {
			t.Fatalf("request: %s", req)
		}
	}
}

func TestNotifyActionsErrors(t *testing.T) {
	if _, err := (&Helper{Path: "/usr/local/bin/sshvault-se"}).NotifyActions("", "x", 0, nil); !errors.Is(err, ErrNoNotifications) {
		t.Fatalf("plain binary: %v", err)
	}
	h := &Helper{Path: offerHelper(t, `{"ok":false,"error":"off","denied":true}`, "")}
	if _, err := h.NotifyActions("", "x", 0, nil); !errors.Is(err, ErrNotificationsOff) {
		t.Fatalf("denied: %v", err)
	}
}
