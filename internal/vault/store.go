package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// readFile reads a vault file. If iCloud has evicted it (“Optimize Mac Storage”), a
// placeholder .<name>.icloud sits next to it instead; this reports ErrEvicted.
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

// writeFileAtomic writes via a temporary file in the same directory and renames it,
// so that iCloud and other readers never see a partial file.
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

// decodeStrict rejects unknown fields and trailing data: everything in the file
// must be covered by the MAC or hash.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// encoding/json has no typed error for this case; recognise its message.
		if field, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			return unknownFieldError{field: field}
		}
		return err
	}
	if dec.More() {
		return errors.New("data after the JSON object")
	}
	return nil
}

type unknownFieldError struct{ field string }

func (e unknownFieldError) Error() string { return "unknown field " + e.field }

// WriteFileAtomic is writeFileAtomic for local files outside the vault (config).
func WriteFileAtomic(path string, data []byte) error { return writeFileAtomic(path, data) }
