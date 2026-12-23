package approve

import (
	"strings"
	"testing"
)

func TestNotifyUnlockConfig(t *testing.T) {
	c, _ := ParseConfig(strings.NewReader(""))
	if c.NotifyUnlock {
		t.Fatal("notify-unlock defaults to no")
	}
	c, err := ParseConfig(strings.NewReader("notify-unlock yes\nnotify yes"))
	if err != nil || !c.NotifyUnlock || !c.Notify {
		t.Fatalf("notify-unlock yes: %+v %v", c, err)
	}
	c, err = ParseConfig(strings.NewReader("notify-unlock no"))
	if err != nil || c.NotifyUnlock {
		t.Fatalf("notify-unlock no: %+v %v", c, err)
	}
	for _, bad := range []string{"notify-unlock maybe", "host a\n  approve-for 1m\n  notify-unlock no"} {
		if _, err := ParseConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: error expected", bad)
		}
	}
}

func TestVaultNotices(t *testing.T) {
	var got []string
	n := &VaultNotices{Enabled: true, Notify: func(title, text string) { got = append(got, text) }}
	n.Unlocked()
	n.Locked(true)
	n.Locked(false) // screen locked while the vault was closed: no notice
	if len(got) != 2 || !strings.Contains(got[0], "unlocked") || !strings.Contains(got[1], "locked") {
		t.Fatalf("notices: %q", got)
	}
	got = nil
	n.Enabled = false
	n.Unlocked()
	n.Locked(true)
	if len(got) != 0 {
		t.Fatalf("disabled but notified: %q", got)
	}
}
