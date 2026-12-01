package agent

import (
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

// hostKeys maps test host keys to the names known_hosts would give them.
type hostKeys map[string][]string

func (h hostKeys) lookup(k ssh.PublicKey) []string { return h[string(k.Marshal())] }

func scopedSession(t *testing.T, rec *recordingApprover) (*session, map[string]ssh.Signer, ssh.Signer, ssh.Signer) {
	t.Helper()
	keys := NewMemoryKeys()
	signers := map[string]ssh.Signer{"github": newEd25519(t), "work": newEd25519(t), "any": newEd25519(t)}
	keys.AddEntry(signers["github"], Entry{Comment: "github", Hosts: []string{"github.com"}})
	keys.AddEntry(signers["work"], Entry{Comment: "work", Hosts: []string{"github.com"}})
	keys.AddEntry(signers["any"], Entry{Comment: "any"})
	gh, other := newEd25519(t), newEd25519(t)
	names := hostKeys{string(gh.PublicKey().Marshal()): {"github.com", "140.82.121.4"}}
	a := New(keys, rec, quiet)
	a.HostNames = names.lookup
	return a.Session(Peer{PID: 1}).(*session), signers, gh, other
}

func bind(t *testing.T, s *session, host ssh.Signer, sid []byte) {
	t.Helper()
	if _, err := s.Extension("session-bind@openssh.com", bindMsg(t, host, sid, false)); err != nil {
		t.Fatal(err)
	}
}

func comments(t *testing.T, s *session) []string {
	t.Helper()
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range list {
		out = append(out, k.Comment)
	}
	return out
}

func TestListFiltersByBoundHost(t *testing.T) {
	s, _, gh, _ := scopedSession(t, &recordingApprover{})
	if got := comments(t, s); len(got) != 3 {
		t.Fatalf("unbound (ssh-add -L): %v, want all 3", got)
	}
	bind(t, s, gh, []byte("sid"))
	if got := comments(t, s); len(got) != 2 || got[0] != "github" || got[1] != "work" {
		t.Fatalf("bound to github.com: %v, want only the github.com keys", got)
	}

	s2, _, _, other := scopedSession(t, &recordingApprover{})
	bind(t, s2, other, []byte("sid"))
	if got := comments(t, s2); len(got) != 1 || got[0] != "any" {
		t.Fatalf("bound to another host: %v, want only unscoped keys", got)
	}
}

func TestScopedKeySignsOnlyForItsHosts(t *testing.T) {
	rec := &recordingApprover{}
	s, signers, gh, other := scopedSession(t, rec)
	key := signers["github"].PublicKey()

	// Other host: refused without a dialog.
	bind(t, s, other, []byte("sid-other"))
	if _, err := s.Sign(key, authData([]byte("sid-other"), "git", key, other.PublicKey())); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("scoped key for another host: %v, want ErrHostNotAllowed", err)
	}
	// No session-bind (host unknown): refused as well.
	s2, signers2, _, _ := scopedSession(t, rec)
	key2 := signers2["github"].PublicKey()
	if _, err := s2.Sign(key2, authData([]byte("sid"), "git", key2, nil)); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("scoped key without session-bind: %v, want ErrHostNotAllowed", err)
	}
	if len(rec.requests) != 0 {
		t.Fatal("no dialog for refused host")
	}
	// Matching host: approved and signed.
	s3, signers3, gh3, _ := scopedSession(t, rec)
	_ = gh
	key3 := signers3["github"].PublicKey()
	bind(t, s3, gh3, []byte("sid-gh"))
	if _, err := s3.Sign(key3, authData([]byte("sid-gh"), "git", key3, gh3.PublicKey())); err != nil {
		t.Fatalf("scoped key for its host: %v", err)
	}
	// Unscoped key works for any host.
	any := signers["any"].PublicKey()
	if _, err := s.Sign(any, authData([]byte("sid-other"), "git", any, other.PublicKey())); err != nil {
		t.Fatalf("unscoped key: %v", err)
	}
}

func TestHostMatches(t *testing.T) {
	names := []string{"db1.prod.example.com", "10.0.0.5"}
	for _, tc := range []struct {
		patterns []string
		fp       string
		want     bool
	}{
		{[]string{"*.prod.example.com"}, "SHA256:x", true},
		{[]string{"10.0.0.5"}, "SHA256:x", true},
		{[]string{"[db1.prod.example.com]:2222"}, "SHA256:x", true},
		{[]string{"SHA256:abc"}, "SHA256:abc", true},
		{[]string{"github.com"}, "SHA256:x", false},
		{[]string{"SHA256:abc"}, "SHA256:x", false},
		{nil, "SHA256:x", false},
	} {
		if got := HostMatches(tc.patterns, names, tc.fp); got != tc.want {
			t.Errorf("%v: %v, want %v", tc.patterns, got, tc.want)
		}
	}
}
