package browser

import (
	"strings"

	"github.com/perch/perch/internal/store"
)

// browserKeep is how many rotated snapshots of the history to retain.
const browserKeep = 3

// Save writes a browsing-history report to path so the last collection survives
// a restart and the GUI can show it immediately on startup. When path ends in
// ".gz" the snapshot is gzip-compressed and previous versions are rotated aside
// (path.1 … path.3), log-style. The 0600 mode matters either way: this file
// holds sensitive browsing history. A no-op when path is empty.
func Save(path string, rep Report) error {
	if path == "" {
		return nil
	}
	if !strings.HasSuffix(path, ".gz") {
		path += ".gz"
	}
	return store.WriteJSONGz(path, rep, browserKeep)
}

// Load reads a report written by Save. It transparently reads the gzip form and
// falls back to a legacy uncompressed file. It returns ok=false for a missing
// or corrupt file, leaving the caller to collect afresh.
func Load(path string) (rep Report, ok bool) {
	if path == "" {
		return Report{}, false
	}
	if !strings.HasSuffix(path, ".gz") {
		path += ".gz"
	}
	if ok, err := store.ReadJSONGz(path, &rep); ok && err == nil {
		return rep, true
	}
	return Report{}, false
}
