// Package store is perch's embedded, pure-Go storage engine: a segmented,
// gzip-compressed, log-rotating record database for high-volume streams (the
// timeline) and a compressed, versioned document store for snapshots (the
// dependency, browser and host inventories). It has no cgo and no external
// dependency — it is built from the standard library alone, in keeping with
// perch's self-contained ethos.
//
// A Log is an append-only stream kept as a directory of segments. New records
// land in a plain active segment; when that segment grows past a size (or ages
// past a limit) it is sealed — gzip-compressed to `seg-<n>.ndjson.gz` — and a
// fresh active segment begins. Retention then prunes the oldest sealed segments
// to stay within a segment count, a total compressed size, or an age, exactly
// like rotating log files; pruned segments are deleted, or, when archiving is
// on, folded into a monthly `archive/<YYYY-MM>.tar.gz` first. A manifest tracks
// each segment's record count, time span and compressed size, so stats and
// retention never need to read the data back.
package store

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// LogConfig tunes a Log's rotation and retention. Zero values pick defaults
// (noted) or disable the rule (noted as "0 = off").
type LogConfig struct {
	// SegmentBytes seals the active segment once it would exceed this many
	// bytes (uncompressed). Default 16 MiB.
	SegmentBytes int64
	// SegmentAge seals the active segment when its oldest record is older than
	// this, even if it has not reached SegmentBytes. 0 = off.
	SegmentAge time.Duration
	// MaxSegments keeps at most this many sealed segments. 0 = off.
	MaxSegments int
	// MaxTotalBytes keeps sealed segments whose combined compressed size stays
	// under this. 0 = off. Default 512 MiB.
	MaxTotalBytes int64
	// MaxAge drops sealed segments whose newest record is older than this.
	// 0 = off.
	MaxAge time.Duration
	// Archive folds a pruned segment into archive/<YYYY-MM>.tar.gz instead of
	// deleting it outright.
	Archive bool
}

func (c *LogConfig) defaults() {
	if c.SegmentBytes <= 0 {
		c.SegmentBytes = 16 << 20
	}
	if c.MaxTotalBytes == 0 {
		c.MaxTotalBytes = 512 << 20
	}
}

// segment is one sealed segment's manifest entry.
type segment struct {
	Seq   uint64 `json:"seq"`
	File  string `json:"file"`
	Count int64  `json:"count"`
	First int64  `json:"first"` // unix nanoseconds of the first record
	Last  int64  `json:"last"`  // unix nanoseconds of the last record
	Bytes int64  `json:"bytes"` // compressed size on disk
}

// manifest is the on-disk index of a Log's sealed segments.
type manifest struct {
	NextSeq  uint64    `json:"next_seq"`
	Segments []segment `json:"segments"`
}

const (
	activeName   = "active.ndjson"
	manifestName = "manifest.json"
	segPrefix    = "seg-"
	segSuffix    = ".ndjson.gz"
)

// Log is a segmented, rotating, gzip-compressed append-only record stream.
// It is safe for concurrent use.
type Log struct {
	mu  sync.RWMutex
	dir string
	cfg LogConfig

	man      manifest
	active   *os.File
	aw       *bufio.Writer
	aBytes   int64
	aCount   int64
	aFirst   int64 // unix nanos
	aLast    int64
	sealBusy bool
}

// openLog opens or creates a Log in dir.
func openLog(dir string, cfg LogConfig) (*Log, error) {
	cfg.defaults()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Log{dir: dir, cfg: cfg}
	l.loadManifest()
	f, err := os.OpenFile(l.activePath(), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	l.active = f
	l.aw = bufio.NewWriter(f)
	l.scanActiveMeta() // learn size/count/time span of any pre-existing active file
	return l, nil
}

func (l *Log) activePath() string   { return filepath.Join(l.dir, activeName) }
func (l *Log) manifestPath() string { return filepath.Join(l.dir, manifestName) }

// loadManifest reads the manifest, rebuilding a minimal one from the segment
// files on disk when it is missing or corrupt so retention still functions.
func (l *Log) loadManifest() {
	b, err := os.ReadFile(l.manifestPath())
	if err == nil && json.Unmarshal(b, &l.man) == nil {
		return
	}
	l.man = manifest{}
	entries, _ := os.ReadDir(l.dir)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, segPrefix) || !strings.HasSuffix(name, segSuffix) {
			continue
		}
		var seq uint64
		fmt.Sscanf(strings.TrimSuffix(strings.TrimPrefix(name, segPrefix), segSuffix), "%d", &seq)
		fi, err := e.Info()
		if err != nil {
			continue
		}
		l.man.Segments = append(l.man.Segments, segment{Seq: seq, File: name, Bytes: fi.Size()})
		if seq >= l.man.NextSeq {
			l.man.NextSeq = seq + 1
		}
	}
	sort.Slice(l.man.Segments, func(i, j int) bool { return l.man.Segments[i].Seq < l.man.Segments[j].Seq })
	if l.man.NextSeq == 0 {
		l.man.NextSeq = 1
	}
}

// scanActiveMeta reads the current active segment once to learn its byte size,
// record count and time span (so size- and age-based rotation stay accurate
// across restarts). Records are newline-delimited JSON with a "time" field.
func (l *Log) scanActiveMeta() {
	fi, err := l.active.Stat()
	if err != nil {
		return
	}
	l.aBytes = fi.Size()
	if l.aBytes == 0 {
		return
	}
	f, err := os.Open(l.activePath())
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		l.aCount++
		if t := recordNanos(line); t != 0 {
			if l.aFirst == 0 {
				l.aFirst = t
			}
			l.aLast = t
		}
	}
}

// recordNanos extracts the unix-nanosecond timestamp of a record from its
// JSON "time" field, returning 0 when absent or unparseable.
func recordNanos(line []byte) int64 {
	var probe struct {
		Time time.Time `json:"time"`
	}
	if json.Unmarshal(line, &probe) != nil || probe.Time.IsZero() {
		return 0
	}
	return probe.Time.UnixNano()
}

// Append writes one record (a single JSON object, without a trailing newline)
// to the active segment, sealing and rotating first when the segment is full or
// too old. t is the record's timestamp, used for time-span tracking and
// age-based rotation/retention; pass the record's own time. Nil-safe.
func (l *Log) Append(t time.Time, rec []byte) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	need := int64(len(rec)) + 1
	ageHit := l.cfg.SegmentAge > 0 && l.aFirst != 0 &&
		time.Since(time.Unix(0, l.aFirst)) > l.cfg.SegmentAge
	if l.aBytes > 0 && (l.aBytes+need > l.cfg.SegmentBytes || ageHit) {
		if err := l.sealLocked(); err != nil {
			return err
		}
	}
	if _, err := l.aw.Write(rec); err != nil {
		return err
	}
	if err := l.aw.WriteByte('\n'); err != nil {
		return err
	}
	// Flush so a reader (and a crash) sees a complete record; the OS page cache
	// keeps this cheap.
	if err := l.aw.Flush(); err != nil {
		return err
	}
	l.aBytes += need
	l.aCount++
	n := t.UnixNano()
	if t.IsZero() {
		n = time.Now().UnixNano()
	}
	if l.aFirst == 0 {
		l.aFirst = n
	}
	l.aLast = n
	return nil
}

// Rotate seals the active segment immediately (if non-empty) and enforces
// retention. Useful on a clean shutdown or a scheduled roll. Nil-safe.
func (l *Log) Rotate() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.aBytes == 0 {
		return nil
	}
	return l.sealLocked()
}

// sealLocked compresses the active segment into a new sealed segment, resets
// the active file, records the segment in the manifest and enforces retention.
// The caller holds l.mu.
func (l *Log) sealLocked() error {
	if err := l.aw.Flush(); err != nil {
		return err
	}
	seq := l.man.NextSeq
	segFile := fmt.Sprintf("%s%010d%s", segPrefix, seq, segSuffix)
	compBytes, err := gzipFile(l.activePath(), filepath.Join(l.dir, segFile))
	if err != nil {
		return err
	}
	l.man.Segments = append(l.man.Segments, segment{
		Seq: seq, File: segFile, Count: l.aCount,
		First: l.aFirst, Last: l.aLast, Bytes: compBytes,
	})
	l.man.NextSeq = seq + 1

	// Reset the active file to empty.
	if err := l.active.Truncate(0); err != nil {
		return err
	}
	if _, err := l.active.Seek(0, 0); err != nil {
		return err
	}
	l.aw.Reset(l.active)
	l.aBytes, l.aCount, l.aFirst, l.aLast = 0, 0, 0, 0

	l.enforceRetentionLocked()
	return l.saveManifestLocked()
}

// enforceRetentionLocked prunes sealed segments down to the configured limits,
// archiving each pruned segment first when Archive is on. Caller holds l.mu.
func (l *Log) enforceRetentionLocked() {
	segs := l.man.Segments // oldest first (sorted on seal/load)
	prune := make([]bool, len(segs))

	if l.cfg.MaxSegments > 0 && len(segs) > l.cfg.MaxSegments {
		for i := 0; i < len(segs)-l.cfg.MaxSegments; i++ {
			prune[i] = true
		}
	}
	if l.cfg.MaxTotalBytes > 0 {
		var sum int64
		for i := len(segs) - 1; i >= 0; i-- { // newest first
			sum += segs[i].Bytes
			if sum > l.cfg.MaxTotalBytes {
				prune[i] = true
			}
		}
	}
	if l.cfg.MaxAge > 0 {
		cutoff := time.Now().Add(-l.cfg.MaxAge).UnixNano()
		for i := range segs {
			if segs[i].Last != 0 && segs[i].Last < cutoff {
				prune[i] = true
			}
		}
	}

	kept := segs[:0:0]
	for i, s := range segs {
		if !prune[i] {
			kept = append(kept, s)
			continue
		}
		path := filepath.Join(l.dir, s.File)
		if l.cfg.Archive {
			if err := l.archiveSegment(s); err != nil {
				// Archiving failed: keep the segment rather than lose it.
				kept = append(kept, s)
				continue
			}
		}
		os.Remove(path)
	}
	l.man.Segments = kept
}

// archiveSegment folds a sealed segment into archive/<YYYY-MM>.tar.gz, keyed by
// the month of its newest record.
func (l *Log) archiveSegment(s segment) error {
	month := time.Unix(0, s.Last).UTC().Format("2006-01")
	if s.Last == 0 {
		month = time.Now().UTC().Format("2006-01")
	}
	archiveDir := filepath.Join(l.dir, "archive")
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(l.dir, s.File))
	if err != nil {
		return err
	}
	return appendTarGz(filepath.Join(archiveDir, month+".tar.gz"), s.File, data)
}

func (l *Log) saveManifestLocked() error {
	sort.Slice(l.man.Segments, func(i, j int) bool { return l.man.Segments[i].Seq < l.man.Segments[j].Seq })
	b, err := json.Marshal(l.man)
	if err != nil {
		return err
	}
	return writeFileAtomic(l.manifestPath(), b, 0o600)
}

// Close flushes and closes the active segment.
func (l *Log) Close() error {
	if l == nil || l.active == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.aw != nil {
		l.aw.Flush()
	}
	err := l.active.Close()
	l.active = nil
	return err
}

// Scan walks every record in the log — the active segment and every sealed
// segment — calling fn for each until fn returns false. With newestFirst the
// most recent record comes first. It is read-mostly: it briefly holds a read
// lock to snapshot the sealed-segment list and buffer the (small) active
// segment, then decompresses sealed segments without the lock, so it does not
// stall appends for the length of a scan. Nil-safe.
func (l *Log) Scan(newestFirst bool, fn func(rec []byte) bool) error {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	segs := make([]segment, len(l.man.Segments))
	copy(segs, l.man.Segments)
	activeLines := l.readActiveLinesLocked()
	l.mu.RUnlock()

	if newestFirst {
		for i := len(activeLines) - 1; i >= 0; i-- {
			if !fn(activeLines[i]) {
				return nil
			}
		}
		for i := len(segs) - 1; i >= 0; i-- {
			cont, err := scanSegment(filepath.Join(l.dir, segs[i].File), true, fn)
			if err != nil || !cont {
				return err
			}
		}
		return nil
	}
	for i := 0; i < len(segs); i++ {
		cont, err := scanSegment(filepath.Join(l.dir, segs[i].File), false, fn)
		if err != nil || !cont {
			return err
		}
	}
	for _, line := range activeLines {
		if !fn(line) {
			return nil
		}
	}
	return nil
}

// readActiveLinesLocked returns copies of the active segment's record lines.
// Caller holds at least l.mu.RLock.
func (l *Log) readActiveLinesLocked() [][]byte {
	if l.aw != nil {
		l.aw.Flush()
	}
	f, err := os.Open(l.activePath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		out = append(out, append([]byte(nil), line...))
	}
	return out
}

// scanSegment reads one sealed segment, calling fn per record. A missing file
// (pruned by a concurrent rotation) is skipped, not an error. When reverse is
// set the segment's records are yielded newest first.
func scanSegment(path string, reverse bool, fn func(rec []byte) bool) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return true, nil
		}
		return false, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return true, nil // unreadable segment: skip rather than abort the whole scan
	}
	defer gz.Close()
	sc := bufio.NewScanner(gz)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	if !reverse {
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			if !fn(append([]byte(nil), line...)) {
				return false, nil
			}
		}
		return true, sc.Err()
	}
	var lines [][]byte
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		lines = append(lines, append([]byte(nil), line...))
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if !fn(lines[i]) {
			return false, nil
		}
	}
	return true, sc.Err()
}

// LogStats summarises a Log's on-disk contents.
type LogStats struct {
	Segments    int       `json:"segments"`     // sealed segments
	Records     int64     `json:"records"`      // total across sealed + active
	ActiveBytes int64     `json:"active_bytes"` // uncompressed bytes in the active segment
	SealedBytes int64     `json:"sealed_bytes"` // compressed bytes across sealed segments
	Oldest      time.Time `json:"oldest,omitempty"`
	Newest      time.Time `json:"newest,omitempty"`
}

// Stats returns a snapshot of the log's size and span. Nil-safe.
func (l *Log) Stats() LogStats {
	if l == nil {
		return LogStats{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	st := LogStats{Segments: len(l.man.Segments), ActiveBytes: l.aBytes, Records: l.aCount}
	var oldest, newest int64
	for _, s := range l.man.Segments {
		st.Records += s.Count
		st.SealedBytes += s.Bytes
		if s.First != 0 && (oldest == 0 || s.First < oldest) {
			oldest = s.First
		}
		if s.Last > newest {
			newest = s.Last
		}
	}
	if l.aFirst != 0 && (oldest == 0 || l.aFirst < oldest) {
		oldest = l.aFirst
	}
	if l.aLast > newest {
		newest = l.aLast
	}
	if oldest != 0 {
		st.Oldest = time.Unix(0, oldest)
	}
	if newest != 0 {
		st.Newest = time.Unix(0, newest)
	}
	return st
}

// --- small file helpers ---

// gzipFile gzip-compresses src into dst (atomically via a temp file) and
// returns the compressed size.
func gzipFile(src, dst string) (int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".seg-*.tmp")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	cw := &countingWriter{w: tmp}
	gz := gzip.NewWriter(cw)
	if _, err := io.Copy(gz, in); err != nil {
		gz.Close()
		tmp.Close()
		return 0, err
	}
	if err := gz.Close(); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return 0, err
	}
	return cw.n, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// writeFileAtomic writes b to path via a temp file and rename.
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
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
	return os.Rename(tmpName, path)
}

// appendTarGz adds one file (name, data) to a .tar.gz, creating it or rewriting
// it to preserve existing members. Rewriting streams member-by-member through a
// temp file, so memory stays bounded by the largest single member.
func appendTarGz(path, name string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tar-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	gw := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gw)

	// Copy existing members, if any, skipping one with the same name (replace).
	if old, err := os.Open(path); err == nil {
		func() {
			defer old.Close()
			gr, err := gzip.NewReader(old)
			if err != nil {
				return
			}
			defer gr.Close()
			tr := tar.NewReader(gr)
			for {
				hdr, err := tr.Next()
				if err != nil {
					return
				}
				if hdr.Name == name {
					continue
				}
				var buf bytes.Buffer
				if _, err := buf.ReadFrom(tr); err != nil {
					return
				}
				tw.WriteHeader(hdr)
				tw.Write(buf.Bytes())
			}
		}()
	}

	hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now()}
	if err := tw.WriteHeader(hdr); err != nil {
		tw.Close()
		gw.Close()
		tmp.Close()
		return err
	}
	if _, err := tw.Write(data); err != nil {
		tw.Close()
		gw.Close()
		tmp.Close()
		return err
	}
	if err := tw.Close(); err != nil {
		gw.Close()
		tmp.Close()
		return err
	}
	if err := gw.Close(); err != nil {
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
	return os.Rename(tmpName, path)
}
