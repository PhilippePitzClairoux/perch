// Package clamav lets philonitor use ClamAV's signature corpus without any C
// dependency. It loads ClamAV *hash* signature databases — the whole-file MD5
// (.hdb) and SHA1/SHA256 (.hsb) sets, including those packed inside .cvd/.cld
// containers — and matches a file by the digests philonitor already computes.
// The .fp/.sfp false-positive (allow) lists are honoured, so an allowlisted
// hash never fires.
//
// Only whole-file hash signatures are supported: body/logical signatures
// (.ndb, .ldb, …) and PE section-hash signatures (.hmb, .mdb, .msb) need the
// full ClamAV matcher and are skipped (counted in Stats.Skipped). This covers
// the large hash-identified-malware subset of the corpus with code that is
// pure Go, testable, and safe to run in-process.
package clamav

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type sig struct {
	size int64 // -1 = any size
	name string
}

// DB is a loaded set of hash signatures. It is immutable after loading and
// safe for concurrent lookups.
type DB struct {
	md5    map[string][]sig
	sha1   map[string][]sig
	sha256 map[string][]sig
	allow  map[string]struct{} // allowlisted hashes (.fp/.sfp), any algorithm
	stats  Stats
}

// Stats counts what was loaded.
type Stats struct {
	Files   int `json:"files"`   // database files parsed
	MD5     int `json:"md5"`     // .hdb signatures
	SHA1    int `json:"sha1"`    // .hsb SHA1 signatures
	SHA256  int `json:"sha256"`  // .hsb SHA256 signatures
	Allow   int `json:"allow"`   // .fp/.sfp allowlist entries
	Skipped int `json:"skipped"` // unsupported signatures/lines
}

// New returns an empty database.
func New() *DB {
	return &DB{
		md5: map[string][]sig{}, sha1: map[string][]sig{}, sha256: map[string][]sig{},
		allow: map[string]struct{}{},
	}
}

// Len is the number of hash signatures loaded.
func (db *DB) Len() int {
	if db == nil {
		return 0
	}
	return db.stats.MD5 + db.stats.SHA1 + db.stats.SHA256
}

// Stats returns load counters. Nil-safe.
func (db *DB) Stats() Stats {
	if db == nil {
		return Stats{}
	}
	return db.stats
}

// Load reads every given file or directory into one database.
func Load(paths ...string) (*DB, error) {
	db := New()
	for _, p := range paths {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if fi.IsDir() {
			if err := db.LoadDir(p); err != nil {
				return nil, err
			}
		} else if err := db.LoadFile(p); err != nil {
			return nil, err
		}
	}
	return db, nil
}

// LoadDir loads every supported database file directly under dir.
func (db *DB) LoadDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if e.IsDir() || !supported(e.Name()) {
			continue
		}
		if err := db.LoadFile(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func supported(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".hdb", ".hsb", ".fp", ".sfp", ".cvd", ".cld":
		return true
	}
	return false
}

// LoadFile loads one database file, dispatching on its extension.
func (db *DB) LoadFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	switch strings.ToLower(filepath.Ext(path)) {
	case ".cvd", ".cld":
		return db.loadContainer(f)
	default:
		db.stats.Files++
		return db.loadLines(filepath.Base(path), f)
	}
}

// loadContainer reads a .cvd/.cld: a 512-byte ASCII header followed by a tar
// archive (gzip-compressed for .cvd, plain for .cld). Supported members are
// parsed; the rest is ignored.
func (db *DB) loadContainer(f io.Reader) error {
	hdr := make([]byte, 512)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return fmt.Errorf("clamav: short container header: %w", err)
	}
	if !bytes.HasPrefix(hdr, []byte("ClamAV-VDB:")) {
		return fmt.Errorf("clamav: not a CVD/CLD container")
	}
	br := bufio.NewReader(f)
	var tr *tar.Reader
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		tr = tar.NewReader(gz)
	} else {
		tr = tar.NewReader(br)
	}
	for {
		th, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if th.Typeflag != tar.TypeReg || !supported(th.Name) {
			continue
		}
		db.stats.Files++
		if err := db.loadLines(filepath.Base(th.Name), tr); err != nil {
			return err
		}
	}
}

// loadLines parses hash-signature lines. The source name's extension decides
// whether entries are detections or allowlist entries.
func (db *DB) loadLines(name string, r io.Reader) error {
	allow := false
	switch strings.ToLower(filepath.Ext(name)) {
	case ".fp", ".sfp":
		allow = true
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		db.addLine(line, allow)
	}
	return sc.Err()
}

// addLine parses "hash:size:name[:...]" and files it by hash algorithm (chosen
// from the hash length). Malformed or unsupported lines are counted skipped.
func (db *DB) addLine(line string, allow bool) {
	parts := strings.Split(line, ":")
	if len(parts) < 3 {
		db.stats.Skipped++
		return
	}
	hash := strings.ToLower(strings.TrimSpace(parts[0]))
	if !isHex(hash) {
		db.stats.Skipped++
		return
	}
	var size int64 = -1
	if s := strings.TrimSpace(parts[1]); s != "" && s != "*" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			db.stats.Skipped++
			return
		}
		size = n
	}
	name := strings.TrimSpace(parts[2])
	if allow {
		db.allow[hash] = struct{}{}
		db.stats.Allow++
		return
	}
	s := sig{size: size, name: name}
	switch len(hash) {
	case 32:
		db.md5[hash] = append(db.md5[hash], s)
		db.stats.MD5++
	case 40:
		db.sha1[hash] = append(db.sha1[hash], s)
		db.stats.SHA1++
	case 64:
		db.sha256[hash] = append(db.sha256[hash], s)
		db.stats.SHA256++
	default:
		db.stats.Skipped++ // PE-section or other hash lengths we can't whole-file match
	}
}

// Match reports the signature name for a file with the given digests and size,
// or ("", false) if none matches (or the file is allowlisted). Hashes are
// matched lower-cased; pass "" for any you do not have. Nil-safe.
func (db *DB) Match(md5, sha1, sha256 string, size int64) (string, bool) {
	if db == nil {
		return "", false
	}
	md5, sha1, sha256 = strings.ToLower(md5), strings.ToLower(sha1), strings.ToLower(sha256)
	for _, h := range []string{md5, sha1, sha256} {
		if h == "" {
			continue
		}
		if _, ok := db.allow[h]; ok {
			return "", false // explicitly trusted
		}
	}
	for _, c := range []struct {
		h string
		m map[string][]sig
	}{{md5, db.md5}, {sha1, db.sha1}, {sha256, db.sha256}} {
		if c.h == "" {
			continue
		}
		for _, s := range c.m[c.h] {
			if s.size < 0 || s.size == size {
				return s.name, true
			}
		}
	}
	return "", false
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
