package store

import (
	"fmt"
	"path/filepath"
	"strings"
)

// DB is an embedded store rooted at a directory. It hands out named Logs
// (segmented record streams) and a Docs document store, all under that root.
type DB struct {
	dir string
}

// Open creates (if needed) and opens a store rooted at dir.
func Open(dir string) (*DB, error) {
	if dir == "" {
		return nil, fmt.Errorf("store: empty directory")
	}
	return &DB{dir: dir}, nil
}

// Dir returns the store's root directory.
func (db *DB) Dir() string { return db.dir }

// Log opens the named record stream, creating it under <root>/<name>/. The name
// must be a simple identifier (no path separators).
func (db *DB) Log(name string, cfg LogConfig) (*Log, error) {
	if db == nil {
		return nil, fmt.Errorf("store: nil DB")
	}
	if !safeName(name) {
		return nil, fmt.Errorf("store: invalid log name %q", name)
	}
	return openLog(filepath.Join(db.dir, name), cfg)
}

// Docs returns the document store under <root>/docs/, for compressed,
// versioned JSON snapshots.
func (db *DB) Docs() *Docs {
	return &Docs{dir: filepath.Join(db.dir, "docs")}
}

// safeName reports whether name is a single path element with no traversal.
func safeName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return false
	}
	return true
}
