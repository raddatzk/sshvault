package vault

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// A Mac with an older sshvault meets a vault that a newer sshvault has written to: it must say
// "update sshvault", but still treat the data as untrusted (ErrTampered), because an attacker
// could add unknown fields just as well.
// reseal updates the manifest hash of an entry file with the real MAC key, as a newer
// sshvault on another Mac would after writing the entry.
func (f *fixture) reseal(info Info) {
	f.t.Helper()
	u := f.unlock()
	defer u.Close()
	m, err := u.v.readManifest()
	if err != nil {
		f.t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.entryPath(info))
	m.Entries[info.ID] = fileHash(raw)
	if err := u.v.writeManifest(m, u.keys.mac); err != nil {
		f.t.Fatal(err)
	}
}

func TestNewerVersionIsReportedButStillRefused(t *testing.T) {
	cases := map[string]func(f *fixture, info Info){
		"unknown manifest field": func(f *fixture, _ Info) {
			f.editJSON(f.path("manifest.json"), func(m map[string]any) { m["writer"] = "sshvault 9.0" })
		},
		"newer manifest format": func(f *fixture, _ Info) {
			f.editJSON(f.path("manifest.json"), func(m map[string]any) { m["format"] = 2 })
		},
		// A newer sshvault also updates the entry's hash in the manifest; reseal like it would.
		"unknown entry field": func(f *fixture, info Info) {
			f.editJSON(f.entryPath(info), func(m map[string]any) { m["expires"] = "2027-01-01" })
			f.reseal(info)
		},
		"newer entry format": func(f *fixture, info Info) {
			f.editJSON(f.entryPath(info), func(m map[string]any) { m["format"] = 2 })
			f.reseal(info)
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			info := f.importKey("github", genKeys(t)["ed25519"])
			edit(f, info)
			_, err := f.vault.List()
			if err == nil {
				u, uerr := f.vault.Unlock("test")
				if uerr == nil {
					_, err = u.Verify()
					u.Close()
				} else {
					err = uerr
				}
			}
			if !errors.Is(err, ErrNewerVersion) {
				t.Fatalf("%v: want ErrNewerVersion", err)
			}
			if !errors.Is(err, ErrTampered) {
				t.Fatal("must still count as tampered (data is not trusted)")
			}
			if !strings.Contains(err.Error(), "update sshvault") {
				t.Fatalf("message should tell the user to update: %v", err)
			}
		})
	}
}
