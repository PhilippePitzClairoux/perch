package store

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Docs is a store of gzip-compressed JSON documents keyed by name, with
// log-style version rotation: writing a key rolls the previous value aside to
// key.1, key.2, … up to a kept depth, so a few recent snapshots survive while
// old ones fall off — the same discipline as rotating log files, applied to the
// "various information" perch collects (dependency, browser and host
// inventories). Values are compressed, since these snapshots are repetitive
// JSON that shrinks dramatically under gzip.
type Docs struct {
	dir string
}

// path returns the on-disk path for a document key (stored as <key>.json.gz).
func (d *Docs) path(key string) string { return filepath.Join(d.dir, key+".json.gz") }

// Put writes v as gzip-compressed JSON under key, atomically, keeping up to
// `keep` previous versions as <key>.json.gz.1 … .N (0 = keep none, just
// overwrite). Files are 0600: snapshots can hold sensitive data.
func (d *Docs) Put(key string, v any, keep int) error {
	if !safeName(key) {
		return fmt.Errorf("store: invalid doc key %q", key)
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	rotateVersions(d.path(key), keep)
	return writeFileAtomic(d.path(key), buf.Bytes(), 0o600)
}

// Get reads the current value of key into v. It returns ok=false when the key
// does not exist, and transparently reads a legacy uncompressed <key>.json when
// the compressed form is absent (eased upgrades).
func (d *Docs) Get(key string, v any) (ok bool, err error) {
	if !safeName(key) {
		return false, fmt.Errorf("store: invalid doc key %q", key)
	}
	b, err := readMaybeGzip(d.path(key))
	if os.IsNotExist(err) {
		// Legacy plain-JSON fallback.
		if b2, err2 := os.ReadFile(filepath.Join(d.dir, key+".json")); err2 == nil {
			b, err = b2, nil
		} else {
			return false, nil
		}
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, err
	}
	return true, nil
}

// rotateVersions shifts key.gz -> key.gz.1 -> … -> key.gz.N, dropping the
// oldest, before a fresh value is written to the base path. A no-op when keep
// <= 0 or the base file does not yet exist.
func rotateVersions(base string, keep int) {
	if keep <= 0 {
		return
	}
	if _, err := os.Stat(base); err != nil {
		return // nothing to rotate yet
	}
	os.Remove(fmt.Sprintf("%s.%d", base, keep))
	for i := keep - 1; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", base, i), fmt.Sprintf("%s.%d", base, i+1))
	}
	os.Rename(base, base+".1")
}

// readMaybeGzip reads a file, transparently decompressing it when it is gzip.
func readMaybeGzip(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		return io.ReadAll(gz)
	}
	return raw, nil
}

// WriteJSONGz writes v to path as gzip-compressed JSON (atomically, 0600),
// rotating up to `keep` previous versions aside as path.1 … path.N. It is the
// standalone form of Docs.Put for callers that persist to an explicit path
// (the dependency, browser and host snapshots). path should end in ".gz".
func WriteJSONGz(path string, v any, keep int) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	rotateVersions(path, keep)
	return writeFileAtomic(path, buf.Bytes(), 0o600)
}

// ReadJSONGz reads v from a gzip-or-plain JSON file written by WriteJSONGz. It
// returns ok=false for a missing file, and also tries a legacy sibling with the
// ".gz" suffix removed so a prior plain-JSON file still loads after upgrade.
func ReadJSONGz(path string, v any) (ok bool, err error) {
	if path == "" {
		return false, nil
	}
	b, err := readMaybeGzip(path)
	if os.IsNotExist(err) {
		legacy := path
		if filepath.Ext(path) == ".gz" {
			legacy = path[:len(path)-len(".gz")]
		}
		if legacy != path {
			if b2, err2 := os.ReadFile(legacy); err2 == nil {
				b, err = b2, nil
			} else {
				return false, nil
			}
		} else {
			return false, nil
		}
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, err
	}
	return true, nil
}
