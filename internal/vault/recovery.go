package vault

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
)

// Recovery (DESIGN.md, “Recovery passphrase” under “Pairing in variant B”): the vault key is wrapped a second time, with a key that
// Argon2id derives from the recovery passphrase. Whoever has the passphrase gets into the
// vault without a paired device; that is why sshvault generates it randomly itself
// (150 bits) instead of letting the user choose one.

var (
	ErrNoRecovery      = errors.New("sshvault: no recovery passphrase is set up for this vault")
	ErrWrongPassphrase = errors.New("sshvault: wrong recovery passphrase")
)

// RecoveryRecord lives in the manifest (covered by the HMAC). The Argon2 parameters are also
// part of the AAD: changing them before a recover only makes decryption fail.
type RecoveryRecord struct {
	KDF        string `json:"kdf"`
	Salt       []byte `json:"salt"`
	Time       uint32 `json:"time"`
	MemoryKiB  uint32 `json:"memory_kib"`
	Threads    uint32 `json:"threads"`
	Nonce      []byte `json:"nonce"`
	WrappedKey []byte `json:"wrapped_key"`
}

type argon2Params struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint32
}

// recoveryParams for new recovery records: 256 MiB, 3 passes (≈1 s on Apple Silicon).
// Tests set smaller values.
var recoveryParams = argon2Params{Time: 3, MemoryKiB: 256 * 1024, Threads: 4}

// Upper bounds when reading: a tampered manifest must not be able to cripple recover.
const (
	maxArgonTime    = 10
	maxArgonMemory  = 1024 * 1024 // 1 GiB
	maxArgonThreads = 16
)

// Crockford Base32: without I, L, O, U; look-alikes are normalized when typed in.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const recoveryLength = 30 // characters of 5 bits each = 150 bits

// NewRecoveryPassphrase returns e.g. “7K2QD-M9XTF-…” (6 groups of 5 characters).
func NewRecoveryPassphrase() string {
	raw := randomBytes(recoveryLength)
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(crockford[int(c)%32]) // 256 is divisible by 32: uniformly distributed
	}
	return b.String()
}

// NormalizePassphrase accepts input as typed from paper: case-insensitive, spaces and hyphens
// ignored, O→0, I/L→1. Returns the 30 characters as bytes.
func NormalizePassphrase(s string) ([]byte, error) {
	var out []byte
	for _, r := range strings.ToUpper(s) {
		switch r {
		case ' ', '-', '\t', '\n', '\r':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(crockford, r) {
			clear(out)
			return nil, fmt.Errorf("sshvault: character %q does not occur in recovery passphrases", r)
		}
		out = append(out, byte(r))
	}
	if len(out) != recoveryLength {
		clear(out)
		return nil, fmt.Errorf("sshvault: recovery passphrase has %d instead of %d characters", len(out), recoveryLength)
	}
	return out, nil
}

func recoveryAAD(vaultID string, r *RecoveryRecord) []byte {
	return ssh.Marshal(struct {
		Magic   string
		Format  uint32
		VaultID string
		KDF     string
		Salt    []byte
		Time    uint32
		Memory  uint32
		Threads uint32
	}{"sshvault-recovery", formatVersion, vaultID, r.KDF, r.Salt, r.Time, r.MemoryKiB, r.Threads})
}

func recoveryKey(pass []byte, r *RecoveryRecord) []byte {
	return argon2.IDKey(pass, r.Salt, r.Time, r.MemoryKiB, uint8(r.Threads), chacha20poly1305.KeySize)
}

func wrapRecovery(vaultKey, pass []byte, vaultID string) (*RecoveryRecord, error) {
	p := recoveryParams
	r := &RecoveryRecord{KDF: "argon2id", Salt: randomBytes(16), Time: p.Time, MemoryKiB: p.MemoryKiB, Threads: p.Threads}
	key := recoveryKey(pass, r)
	defer clear(key)
	var err error
	r.Nonce, r.WrappedKey, err = seal(key, recoveryAAD(vaultID, r), vaultKey)
	return r, err
}

func openRecovery(r *RecoveryRecord, pass []byte, vaultID string) ([]byte, error) {
	if r.KDF != "argon2id" || r.Time == 0 || r.Time > maxArgonTime || r.MemoryKiB == 0 ||
		r.MemoryKiB > maxArgonMemory || r.Threads == 0 || r.Threads > maxArgonThreads || len(r.Salt) < 16 {
		return nil, tampered("invalid recovery parameters (%s, t=%d, m=%d KiB, p=%d)", r.KDF, r.Time, r.MemoryKiB, r.Threads)
	}
	key := recoveryKey(pass, r)
	defer clear(key)
	vaultKey, err := open(key, recoveryAAD(vaultID, r), r.Nonce, r.WrappedKey)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return vaultKey, nil
}

// SetupRecovery additionally wraps the vault key with the passphrase. replace replaces an
// existing recovery (the old passphrase is no longer valid afterwards).
func (u *Unlocked) SetupRecovery(pass []byte, replace bool) error {
	m, err := u.load()
	if err != nil {
		return err
	}
	if m.Recovery != nil && !replace {
		return errors.New("sshvault: recovery is already set up; replace it only with --replace")
	}
	r, err := wrapRecovery(u.vaultKey, pass, u.vaultID)
	if err != nil {
		return err
	}
	m.Recovery = r
	return u.commit(m)
}

// Recover obtains the vault key with the passphrase, registers this device in the vault and
// binds it. The passphrase authenticates the vault: without it no matching recovery record
// can be built, so a fingerprint comparison is not needed here.
func (v *Vault) Recover(pass []byte) (*Unlocked, error) {
	m, err := v.readManifest()
	if err != nil {
		return nil, err
	}
	if m.Recovery == nil {
		return nil, ErrNoRecovery
	}
	vaultKey, err := openRecovery(m.Recovery, pass, m.VaultID)
	if err != nil {
		return nil, err
	}
	u, err := v.newUnlocked(vaultKey, m)
	if err != nil {
		return nil, err
	}
	wrapped, err := v.Enclave.Wrap(v.Device.PublicKey, u.vaultKey)
	if err != nil {
		u.Close()
		return nil, err
	}
	rec := DeviceRecord{ID: v.Device.ID, Name: v.Device.Name, PublicKey: v.Device.PublicKey, WrappedKey: wrapped, Added: now()}
	if i := slices.IndexFunc(m.Devices, func(d DeviceRecord) bool { return d.ID == v.Device.ID }); i >= 0 {
		m.Devices[i] = rec // e.g. a freshly set-up Mac with a new Secure Enclave key
	} else {
		m.Devices = append(m.Devices, rec)
	}
	m.Counter++
	if err := v.writeManifest(m, u.keys.mac); err != nil {
		u.Close()
		return nil, err
	}
	if err := v.State.bind(binding{VaultID: m.VaultID, KeyID: u.keys.keyID, Counter: m.Counter}); err != nil {
		u.Close()
		return nil, err
	}
	return u, nil
}
