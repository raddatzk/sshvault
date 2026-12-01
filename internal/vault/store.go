package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// readFile liest eine Tresor-Datei. Hat iCloud sie ausgelagert („Mac-Speicher optimieren“),
// liegt statt ihrer ein Platzhalter .<name>.icloud daneben; das meldet ErrEvicted.
func readFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		placeholder := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".icloud")
		if _, perr := os.Stat(placeholder); perr == nil {
			return nil, fmt.Errorf("%w: %s", ErrEvicted, path)
		}
	}
	return raw, err
}

// writeFileAtomic schreibt über eine temporäre Datei im selben Ordner und benennt um,
// damit iCloud und andere Leser nie eine halbe Datei sehen.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// decodeStrict lehnt unbekannte Felder und angehängte Daten ab: alles in der Datei
// muss vom MAC bzw. Hash erfasst sein.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("Daten nach dem JSON-Objekt")
	}
	return nil
}
