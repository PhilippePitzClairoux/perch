package deps

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Save writes an inventory to path atomically (0600), so the last collection
// survives a restart and the GUI can show it immediately on startup. A no-op
// when path is empty.
func Save(path string, inv Inventory) error {
	if path == "" {
		return nil
	}
	b, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".deps-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Load reads an inventory written by Save. It returns ok=false for a missing or
// corrupt file, leaving the caller to collect afresh.
func Load(path string) (inv Inventory, ok bool) {
	if path == "" {
		return Inventory{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Inventory{}, false
	}
	if err := json.Unmarshal(b, &inv); err != nil {
		return Inventory{}, false
	}
	return inv, true
}
