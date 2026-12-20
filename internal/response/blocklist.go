package response

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// BlockEntry blocks an executable by path (resolved to its inode) and/or
// by SHA-256 (any copy, anywhere).
type BlockEntry struct {
	Path   string    `json:"path,omitempty"`
	SHA256 string    `json:"sha256,omitempty"`
	Reason string    `json:"reason,omitempty"`
	Added  time.Time `json:"added"`
}

// Blocklist is the persistent list of blocked executables.
type Blocklist struct {
	path    string
	mu      sync.RWMutex
	entries []BlockEntry
	hashes  map[string]bool
}

// OpenBlocklist loads (or starts) a blocklist file.
func OpenBlocklist(path string) (*Blocklist, error) {
	b := &Blocklist{path: path, hashes: map[string]bool{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &b.entries); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, e := range b.entries {
		if e.SHA256 != "" {
			b.hashes[e.SHA256] = true
		}
	}
	return b, nil
}

// Entries returns a copy of the entries.
func (b *Blocklist) Entries() []BlockEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return slices.Clone(b.entries)
}

// HasHash reports whether sha256 is blocked.
func (b *Blocklist) HasHash(sha256 string) bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.hashes[strings.ToLower(sha256)]
}

// Add appends an entry and saves; duplicates are ignored.
func (b *Blocklist) Add(e BlockEntry) error {
	if e.Path == "" && e.SHA256 == "" {
		return errors.New("block entry needs a path or a sha256")
	}
	e.SHA256 = strings.ToLower(e.SHA256)
	if e.SHA256 != "" && (len(e.SHA256) != 64 || strings.Trim(e.SHA256, "0123456789abcdef") != "") {
		return fmt.Errorf("invalid sha256 %q", e.SHA256)
	}
	if e.Path != "" {
		e.Path = filepath.Clean(e.Path)
	}
	if e.Added.IsZero() {
		e.Added = time.Now().UTC()
	}
	b.mu.Lock()
	for _, x := range b.entries {
		if x.Path == e.Path && x.SHA256 == e.SHA256 {
			b.mu.Unlock()
			return nil
		}
	}
	b.entries = append(b.entries, e)
	if e.SHA256 != "" {
		b.hashes[e.SHA256] = true
	}
	b.mu.Unlock()
	return b.save()
}

// Remove deletes entries whose path or hash equals v; it reports how many.
func (b *Blocklist) Remove(v string) (int, error) {
	b.mu.Lock()
	n := 0
	b.entries = slices.DeleteFunc(b.entries, func(e BlockEntry) bool {
		if e.Path == filepath.Clean(v) || e.SHA256 == strings.ToLower(v) {
			n++
			return true
		}
		return false
	})
	clear(b.hashes)
	for _, e := range b.entries {
		if e.SHA256 != "" {
			b.hashes[e.SHA256] = true
		}
	}
	b.mu.Unlock()
	if n == 0 {
		return 0, nil
	}
	return n, b.save()
}

func (b *Blocklist) save() error {
	b.mu.RLock()
	data, err := json.MarshalIndent(b.entries, "", "  ")
	b.mu.RUnlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	tmp := b.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.path)
}
