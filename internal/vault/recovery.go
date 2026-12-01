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

// Recovery (DESIGN.md, „Recovery“): Der Vault Key wird ein zweites Mal verpackt, mit einem
// Schlüssel, den Argon2id aus der Recovery-Passphrase ableitet. Wer die Passphrase hat, kommt
// ohne ein gekoppeltes Gerät an den Tresor; deshalb erzeugt sshvault sie selbst zufällig
// (150 Bit), statt den Nutzer eine wählen zu lassen.

var (
	ErrNoRecovery      = errors.New("sshvault: für diesen Tresor ist keine Recovery-Passphrase eingerichtet")
	ErrWrongPassphrase = errors.New("sshvault: Recovery-Passphrase falsch")
)

// RecoveryRecord steht im Manifest (vom HMAC erfasst). Die Argon2-Parameter stecken zusätzlich
// in der AAD: Wer sie vor einem recover ändert, bringt nur das Entschlüsseln zum Scheitern.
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

// recoveryParams für neue Recovery-Einträge: 256 MiB, 3 Durchläufe (≈1 s auf Apple Silicon).
// Tests setzen kleinere Werte.
var recoveryParams = argon2Params{Time: 3, MemoryKiB: 256 * 1024, Threads: 4}

// Obergrenzen beim Lesen: Ein manipuliertes Manifest soll recover nicht lahmlegen können.
const (
	maxArgonTime    = 10
	maxArgonMemory  = 1024 * 1024 // 1 GiB
	maxArgonThreads = 16
)

// Crockford-Base32: ohne I, L, O, U; beim Eintippen werden Verwechsler normalisiert.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const recoveryLength = 30 // Zeichen à 5 Bit = 150 Bit

// NewRecoveryPassphrase liefert z. B. „7K2QD-M9XTF-…“ (6 Gruppen à 5 Zeichen).
func NewRecoveryPassphrase() string {
	raw := randomBytes(recoveryLength)
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(crockford[int(c)%32]) // 256 ist durch 32 teilbar: gleichverteilt
	}
	return b.String()
}

// NormalizePassphrase akzeptiert Eingaben wie vom Papier abgetippt: Groß/klein egal, Leerzeichen
// und Bindestriche egal, O→0, I/L→1. Liefert die 30 Zeichen als Bytes.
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
			return nil, fmt.Errorf("sshvault: Zeichen %q kommt in Recovery-Passphrasen nicht vor", r)
		}
		out = append(out, byte(r))
	}
	if len(out) != recoveryLength {
		clear(out)
		return nil, fmt.Errorf("sshvault: Recovery-Passphrase hat %d statt %d Zeichen", len(out), recoveryLength)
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
		return nil, tampered("unzulässige Recovery-Parameter (%s, t=%d, m=%d KiB, p=%d)", r.KDF, r.Time, r.MemoryKiB, r.Threads)
	}
	key := recoveryKey(pass, r)
	defer clear(key)
	vaultKey, err := open(key, recoveryAAD(vaultID, r), r.Nonce, r.WrappedKey)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return vaultKey, nil
}

// SetupRecovery verpackt den Vault Key zusätzlich mit der Passphrase. replace ersetzt eine
// bestehende Recovery (die alte Passphrase gilt danach nicht mehr).
func (u *Unlocked) SetupRecovery(pass []byte, replace bool) error {
	m, err := u.load()
	if err != nil {
		return err
	}
	if m.Recovery != nil && !replace {
		return errors.New("sshvault: Recovery ist schon eingerichtet; ersetzen nur mit --replace")
	}
	r, err := wrapRecovery(u.vaultKey, pass, u.vaultID)
	if err != nil {
		return err
	}
	m.Recovery = r
	return u.commit(m)
}

// Recover holt den Vault Key mit der Passphrase, trägt dieses Gerät in den Tresor ein und
// bindet es. Die Passphrase authentisiert den Tresor: Ohne sie lässt sich kein passender
// Recovery-Eintrag bauen, ein Fingerprint-Vergleich ist hier nicht nötig.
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
		m.Devices[i] = rec // z. B. neu aufgesetzter Mac mit neuem Secure-Enclave-Schlüssel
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
