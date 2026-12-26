// Package clamav lets perch use ClamAV's signature corpus without any C
// dependency. It loads ClamAV databases, also those packed inside .cvd/.cld
// containers, and uses
//
//   - checksums of whole files (.hdb, .hsb), compared with the digests perch
//     already computes;
//   - body signatures (.ndb) and logical signatures (.ldb) for ELF files, for
//     text and for any file, searched for in the contents (see MatchContent).
//
// The .fp/.sfp false-positive lists and the .ign/.ign2 lists of withdrawn
// signatures are honoured.
//
// Not used: signatures for other file types (Windows programs, documents,
// mail, ...), checksums of PE sections (.mdb, .msb), bytecode, and the few
// signatures with features this package does not know. perch does not unpack
// files either, so signatures for the inside of archives do not apply.
package clamav

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DB is a loaded set of hash signatures. It is immutable after loading and
// safe for concurrent lookups.
type DB struct {
	md5    hashes[[16]byte]
	sha1   hashes[[20]byte]
	sha256 hashes[[32]byte]
	names  names
	allow  map[string]struct{} // allowlisted hashes (.fp/.sfp), any algorithm
	ignore ignoreList
	pats   patterns
	stats  Stats
	files  []FileInfo
}

// Stats counts what was loaded.
type Stats struct {
	Files   int `json:"files"`   // database files parsed
	MD5     int `json:"md5"`     // .hdb signatures
	SHA1    int `json:"sha1"`    // .hsb SHA1 signatures
	SHA256  int `json:"sha256"`  // .hsb SHA256 signatures
	Allow   int `json:"allow"`   // .fp/.sfp allowlist entries
	Body    int `json:"body"`    // .ndb signatures
	Logical int `json:"logical"` // .ldb signatures
	Other   int `json:"other"`   // .ndb/.ldb signatures for file types perch does not look into
	Skipped int `json:"skipped"` // unsupported signatures/lines
}

// FileInfo describes one loaded database file.
type FileInfo struct {
	Path    string `json:"path"`
	Version int    `json:"version,omitempty"` // containers only
	// Built is the build date in a container's header (zero if absent).
	Built time.Time `json:"built,omitzero"`
	// Declared is the signature total in a container's header. It exceeds
	// Stats because perch does not use every kind of signature.
	Declared int   `json:"declared,omitempty"`
	Stats    Stats `json:"stats"`
}

// Files lists the loaded database files. Nil-safe.
func (db *DB) Files() []FileInfo {
	if db == nil {
		return nil
	}
	return db.files
}

// sub returns the counters accumulated since before.
func (s Stats) sub(before Stats) Stats {
	return Stats{
		Files: s.Files - before.Files, MD5: s.MD5 - before.MD5, SHA1: s.SHA1 - before.SHA1,
		SHA256: s.SHA256 - before.SHA256, Allow: s.Allow - before.Allow, Body: s.Body - before.Body,
		Logical: s.Logical - before.Logical, Other: s.Other - before.Other, Skipped: s.Skipped - before.Skipped,
	}
}

// Len is the number of usable signatures.
func (s Stats) Len() int { return s.MD5 + s.SHA1 + s.SHA256 + s.Body + s.Logical }

// parseHeader reads the descriptive fields of a CVD/CLD header:
// "ClamAV-VDB:<build time>:<version>:<signatures>:…". Unreadable fields
// stay zero.
func parseHeader(hdr []byte, fi *FileInfo) {
	parts := strings.SplitN(string(hdr), ":", 5)
	if len(parts) < 4 {
		return
	}
	if t, err := time.Parse("2 Jan 2006 15-04 -0700", strings.TrimSpace(parts[1])); err == nil {
		fi.Built = t
	}
	fi.Version, _ = strconv.Atoi(strings.TrimSpace(parts[2]))
	fi.Declared, _ = strconv.Atoi(strings.TrimSpace(parts[3]))
}

// New returns an empty database.
func New() *DB {
	return &DB{allow: map[string]struct{}{}, ignore: ignoreList{}}
}

// Len is the number of signatures loaded.
func (db *DB) Len() int {
	if db == nil {
		return 0
	}
	return db.stats.Len()
}

// Stats returns load counters. Nil-safe.
func (db *DB) Stats() Stats {
	if db == nil {
		return Stats{}
	}
	return db.stats
}

// Load reads every given file or directory into one database. Of a
// directory, it loads the supported files directly in it.
func Load(paths ...string) (*DB, error) {
	var files []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if !e.IsDir() && Supported(e.Name()) {
				files = append(files, filepath.Join(p, e.Name()))
			}
		}
	}
	db := New()
	// Signatures that ClamAV has withdrawn can be named in any of the files.
	for _, only := range []bool{true, false} {
		for _, f := range files {
			if err := db.loadFile(f, only); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
		}
	}
	db.finish()
	return db, nil
}

// finish makes a filled database ready for lookups.
func (db *DB) finish() {
	var wg sync.WaitGroup
	wg.Go(func() { db.md5.sort(func(a, b *[16]byte) int { return bytes.Compare(a[:], b[:]) }) })
	wg.Go(func() { db.sha1.sort(func(a, b *[20]byte) int { return bytes.Compare(a[:], b[:]) }) })
	wg.Go(func() { db.sha256.sort(func(a, b *[32]byte) int { return bytes.Compare(a[:], b[:]) }) })
	db.pats.finish()
	wg.Wait()
	db.names.index, db.names.buf = nil, slices.Clip(db.names.buf)
}

// Supported reports whether name has a database extension perch loads.
func Supported(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".hdb", ".hsb", ".fp", ".sfp", ".ndb", ".ldb", ".ign", ".ign2", ".cvd", ".cld":
		return true
	}
	return false
}

func isIgnoreList(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".ign" || ext == ".ign2"
}

// loadFile loads the ignore lists of one database file, or all the rest.
func (db *DB) loadFile(path string, ignoreLists bool) error {
	ext := strings.ToLower(filepath.Ext(path))
	container := ext == ".cvd" || ext == ".cld"
	if !container && isIgnoreList(path) != ignoreLists {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, before := FileInfo{Path: path}, db.stats
	if container {
		err = db.loadContainer(f, &info, ignoreLists)
	} else {
		db.stats.Files++
		err = db.loadLines(filepath.Base(path), f)
	}
	if err != nil || ignoreLists {
		return err
	}
	info.Stats = db.stats.sub(before)
	db.files = append(db.files, info)
	return nil
}

// loadContainer reads a .cvd/.cld: a 512-byte ASCII header followed by a tar
// archive (gzip-compressed for .cvd, plain for .cld). Supported members are
// parsed; the rest is ignored.
func (db *DB) loadContainer(f io.Reader, info *FileInfo, ignoreLists bool) error {
	hdr := make([]byte, 512)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return fmt.Errorf("clamav: short container header: %w", err)
	}
	if !bytes.HasPrefix(hdr, []byte("ClamAV-VDB:")) {
		return fmt.Errorf("clamav: not a CVD/CLD container")
	}
	parseHeader(hdr, info)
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
		if th.Typeflag != tar.TypeReg || !Supported(th.Name) || isIgnoreList(th.Name) != ignoreLists {
			continue
		}
		db.stats.Files++
		if err := db.loadLines(filepath.Base(th.Name), tr); err != nil {
			return err
		}
	}
}

// loadLines parses the lines of one database file. The extension of its name
// says what they are.
func (db *DB) loadLines(name string, r io.Reader) error {
	ext := strings.ToLower(filepath.Ext(name))
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20) // logical signatures can be long
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || line[0] == '#' {
			continue
		}
		switch ext {
		case ".ign", ".ign2":
			db.ignore.add(line)
		case ".ndb":
			db.addBody(line)
		case ".ldb":
			db.addLogical(line)
		default:
			db.addLine(strings.TrimSpace(line), ext == ".fp" || ext == ".sfp")
		}
	}
	return sc.Err()
}

// ignoreList names withdrawn signatures. With checksums, only the versions of
// the signature whose line has one of these MD5 sums are withdrawn.
type ignoreList map[string][]string

func (l ignoreList) add(line string) {
	name, sum := line, ""
	switch p := strings.Split(line, ":"); len(p) {
	case 1:
	case 2:
		name, sum = p[0], strings.ToLower(p[1])
	default: // database:line number:name
		name = p[2]
	}
	if old, ok := l[name]; sum == "" || ok && old == nil {
		l[name] = nil
	} else {
		l[name] = append(old, sum)
	}
}

func (l ignoreList) has(name, line string) bool {
	sums, ok := l[name]
	if !ok || sums == nil {
		return ok
	}
	sum := md5.Sum([]byte(line))
	return slices.Contains(sums, hex.EncodeToString(sum[:]))
}

// addLine parses "hash:size:name[:...]" and files it by hash algorithm (chosen
// from the hash length). Malformed or unsupported lines are counted skipped.
func (db *DB) addLine(line string, allow bool) {
	parts := strings.Split(line, ":")
	if len(parts) < 3 {
		db.stats.Skipped++
		return
	}
	hash, name := strings.ToLower(strings.TrimSpace(parts[0])), strings.TrimSpace(parts[2])
	sum, err := hex.DecodeString(hash)
	if err != nil {
		db.stats.Skipped++
		return
	}
	size := uint64(anySize)
	if s := strings.TrimSpace(parts[1]); s != "*" && s != "" {
		if size, err = strconv.ParseUint(s, 10, 32); err != nil || size == anySize {
			db.stats.Skipped++
			return
		}
	}
	if allow {
		db.allow[hash] = struct{}{}
		db.stats.Allow++
		return
	}
	if db.ignore.has(name, line) {
		return
	}
	switch len(sum) {
	case 16:
		db.md5.add([16]byte(sum), uint32(size), db.names.add(name))
		db.stats.MD5++
	case 20:
		db.sha1.add([20]byte(sum), uint32(size), db.names.add(name))
		db.stats.SHA1++
	case 32:
		db.sha256.add([32]byte(sum), uint32(size), db.names.add(name))
		db.stats.SHA256++
	default:
		db.stats.Skipped++ // not a checksum we know
	}
}

// Match reports the signature name for a file with the given digests and size,
// or ("", false) if none matches (or the file is allowlisted). Pass "" for
// any digest you do not have. Nil-safe.
func (db *DB) Match(md5, sha1, sha256 string, size int64) (string, bool) {
	if db == nil || db.Allowed(md5, sha1, sha256) {
		return "", false
	}
	if b, _ := hex.DecodeString(md5); len(b) == 16 {
		if n, ok := db.md5.find([16]byte(b), size); ok {
			return db.names.get(n), true
		}
	}
	if b, _ := hex.DecodeString(sha1); len(b) == 20 {
		if n, ok := db.sha1.find([20]byte(b), size); ok {
			return db.names.get(n), true
		}
	}
	if b, _ := hex.DecodeString(sha256); len(b) == 32 {
		if n, ok := db.sha256.find([32]byte(b), size); ok {
			return db.names.get(n), true
		}
	}
	return "", false
}

// Allowed reports whether ClamAV lists a file with one of these digests as a
// known false positive. Nil-safe.
func (db *DB) Allowed(digests ...string) bool {
	if db == nil {
		return false
	}
	for _, h := range digests {
		if _, ok := db.allow[strings.ToLower(h)]; ok && h != "" {
			return true
		}
	}
	return false
}
