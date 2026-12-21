package deps

import (
	"strings"

	"github.com/perch/perch/internal/store"
)

// depsKeep is how many rotated snapshots of the inventory to retain.
const depsKeep = 3

// Save writes an inventory to path, so the last collection survives a restart
// and the GUI can show it immediately on startup. When path ends in ".gz" the
// snapshot is gzip-compressed and previous versions are rotated aside (path.1 …
// path.3), log-style; otherwise it is written as plain JSON. 0600 either way. A
// no-op when path is empty.
func Save(path string, inv Inventory) error {
	if path == "" {
		return nil
	}
	if !strings.HasSuffix(path, ".gz") {
		path += ".gz"
	}
	return store.WriteJSONGz(path, inv, depsKeep)
}

// Load reads an inventory written by Save. It transparently reads the gzip form
// and falls back to a legacy uncompressed file. It returns ok=false for a
// missing or corrupt file, leaving the caller to collect afresh.
func Load(path string) (inv Inventory, ok bool) {
	if path == "" {
		return Inventory{}, false
	}
	if !strings.HasSuffix(path, ".gz") {
		path += ".gz"
	}
	if ok, err := store.ReadJSONGz(path, &inv); ok && err == nil {
		return inv, true
	}
	return Inventory{}, false
}
