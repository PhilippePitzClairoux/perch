package store

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// rec builds a timeline-like JSON record line with a timestamp and a seq.
func rec(seq int, t time.Time) []byte {
	b, _ := json.Marshal(map[string]any{"seq": seq, "time": t, "msg": fmt.Sprintf("record-%d", seq)})
	return b
}

func seqOf(t *testing.T, line []byte) int {
	t.Helper()
	var r struct {
		Seq int `json:"seq"`
	}
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatalf("bad line %q: %v", line, err)
	}
	return r.Seq
}

func TestLogAppendScanRoundTrip(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	lg, err := db.Log("timeline", LogConfig{SegmentBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 100; i++ {
		if err := lg.Append(base.Add(time.Duration(i)*time.Second), rec(i, base.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	// oldest-first
	var got []int
	lg.Scan(false, func(line []byte) bool { got = append(got, seqOf(t, line)); return true })
	if len(got) != 100 || got[0] != 1 || got[99] != 100 {
		t.Fatalf("oldest-first scan wrong: n=%d first=%d last=%d", len(got), got[0], got[99])
	}
	// newest-first
	got = nil
	lg.Scan(true, func(line []byte) bool { got = append(got, seqOf(t, line)); return true })
	if got[0] != 100 || got[99] != 1 {
		t.Fatalf("newest-first scan wrong: first=%d last=%d", got[0], got[99])
	}
	// early stop
	count := 0
	lg.Scan(true, func(line []byte) bool { count++; return count < 5 })
	if count != 5 {
		t.Fatalf("early stop read %d records, want 5", count)
	}
	lg.Close()
}

func TestLogRotationCreatesSegments(t *testing.T) {
	dir := t.TempDir()
	db, _ := Open(dir)
	// Tiny segments so a handful of records rolls over repeatedly.
	lg, err := db.Log("tl", LogConfig{SegmentBytes: 200})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	for i := 1; i <= 50; i++ {
		lg.Append(base.Add(time.Duration(i)*time.Millisecond), rec(i, base.Add(time.Duration(i)*time.Millisecond)))
	}
	st := lg.Stats()
	if st.Segments == 0 {
		t.Fatalf("expected sealed segments after rotation, got %d", st.Segments)
	}
	if st.Records != 50 {
		t.Fatalf("expected 50 records across segments+active, got %d", st.Records)
	}
	// Every record must still be scannable in order despite many rotations.
	var got []int
	lg.Scan(false, func(line []byte) bool { got = append(got, seqOf(t, line)); return true })
	if len(got) != 50 {
		t.Fatalf("scan after rotation returned %d records, want 50", len(got))
	}
	for i := range got {
		if got[i] != i+1 {
			t.Fatalf("records out of order at %d: %d", i, got[i])
		}
	}
	// Segment files exist on disk and are gzip.
	segs, _ := filepath.Glob(filepath.Join(dir, "tl", "seg-*.ndjson.gz"))
	if len(segs) == 0 {
		t.Fatal("no segment files on disk")
	}
	assertGzip(t, segs[0])
	lg.Close()
}

func TestLogReopenKeepsHistory(t *testing.T) {
	dir := t.TempDir()
	base := time.Now()
	{
		db, _ := Open(dir)
		lg, _ := db.Log("tl", LogConfig{SegmentBytes: 300})
		for i := 1; i <= 40; i++ {
			lg.Append(base.Add(time.Duration(i)*time.Second), rec(i, base.Add(time.Duration(i)*time.Second)))
		}
		lg.Close()
	}
	// Reopen: previously sealed segments and the active tail must all be read,
	// and new appends continue without clobbering history.
	db, _ := Open(dir)
	lg, _ := db.Log("tl", LogConfig{SegmentBytes: 300})
	for i := 41; i <= 50; i++ {
		lg.Append(base.Add(time.Duration(i)*time.Second), rec(i, base.Add(time.Duration(i)*time.Second)))
	}
	var got []int
	lg.Scan(false, func(line []byte) bool { got = append(got, seqOf(t, line)); return true })
	if len(got) != 50 {
		t.Fatalf("after reopen scan returned %d, want 50", len(got))
	}
	for i := range got {
		if got[i] != i+1 {
			t.Fatalf("after reopen out of order at %d: %d", i, got[i])
		}
	}
	lg.Close()
}

func TestLogRetentionMaxSegments(t *testing.T) {
	dir := t.TempDir()
	db, _ := Open(dir)
	lg, _ := db.Log("tl", LogConfig{SegmentBytes: 150, MaxSegments: 3})
	base := time.Now()
	for i := 1; i <= 100; i++ {
		lg.Append(base.Add(time.Duration(i)*time.Second), rec(i, base.Add(time.Duration(i)*time.Second)))
	}
	lg.Rotate() // seal the tail too
	st := lg.Stats()
	if st.Segments > 3 {
		t.Fatalf("MaxSegments=3 not enforced: %d sealed segments", st.Segments)
	}
	// Newest records survive; oldest were pruned.
	var maxSeq, minSeq int
	lg.Scan(true, func(line []byte) bool {
		s := seqOf(t, line)
		if s > maxSeq {
			maxSeq = s
		}
		if minSeq == 0 || s < minSeq {
			minSeq = s
		}
		return true
	})
	if maxSeq != 100 {
		t.Fatalf("newest record lost: maxSeq=%d", maxSeq)
	}
	if minSeq == 1 {
		t.Fatal("expected oldest records pruned, but seq 1 still present")
	}
	lg.Close()
}

func TestLogRetentionArchivesToTarGz(t *testing.T) {
	dir := t.TempDir()
	db, _ := Open(dir)
	lg, _ := db.Log("tl", LogConfig{SegmentBytes: 150, MaxSegments: 2, Archive: true})
	base := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= 80; i++ {
		lg.Append(base.Add(time.Duration(i)*time.Second), rec(i, base.Add(time.Duration(i)*time.Second)))
	}
	lg.Rotate()
	lg.Close()

	arch := filepath.Join(dir, "tl", "archive", "2026-03.tar.gz")
	if _, err := os.Stat(arch); err != nil {
		t.Fatalf("expected monthly archive %s: %v", arch, err)
	}
	// The archive is a valid tar.gz holding pruned segment files.
	names := tarGzNames(t, arch)
	if len(names) == 0 {
		t.Fatal("archive holds no members")
	}
	for _, n := range names {
		if !strings.HasPrefix(n, "seg-") || !strings.HasSuffix(n, ".ndjson.gz") {
			t.Fatalf("unexpected archive member %q", n)
		}
	}
}

func TestLogRetentionMaxAge(t *testing.T) {
	dir := t.TempDir()
	db, _ := Open(dir)
	lg, _ := db.Log("tl", LogConfig{SegmentBytes: 120, MaxAge: time.Hour})
	old := time.Now().Add(-48 * time.Hour)
	// Old records -> old sealed segments.
	for i := 1; i <= 30; i++ {
		lg.Append(old.Add(time.Duration(i)*time.Second), rec(i, old.Add(time.Duration(i)*time.Second)))
	}
	// Fresh records -> recent segments; appending triggers retention on seal.
	now := time.Now()
	for i := 31; i <= 60; i++ {
		lg.Append(now.Add(time.Duration(i)*time.Second), rec(i, now.Add(time.Duration(i)*time.Second)))
	}
	lg.Rotate()
	// Only recent records should remain on disk.
	sawOld := false
	lg.Scan(false, func(line []byte) bool {
		if seqOf(t, line) <= 30 {
			sawOld = true
		}
		return true
	})
	if sawOld {
		t.Fatal("MaxAge did not prune old segments")
	}
	lg.Close()
}

func TestDocsPutGetRotation(t *testing.T) {
	db, _ := Open(t.TempDir())
	docs := db.Docs()
	type snap struct {
		N     int      `json:"n"`
		Items []string `json:"items"`
	}
	for i := 1; i <= 5; i++ {
		if err := docs.Put("deps", snap{N: i, Items: []string{"a", "b", "c"}}, 2); err != nil {
			t.Fatal(err)
		}
	}
	var got snap
	ok, err := docs.Get("deps", &got)
	if err != nil || !ok {
		t.Fatalf("Get deps: ok=%v err=%v", ok, err)
	}
	if got.N != 5 {
		t.Fatalf("latest N=%d, want 5", got.N)
	}
	// keep=2 means base + .1 + .2 at most.
	base := filepath.Join(db.Dir(), "docs", "deps.json.gz")
	assertGzip(t, base)
	if _, err := os.Stat(base + ".1"); err != nil {
		t.Errorf("expected rotated .1: %v", err)
	}
	if _, err := os.Stat(base + ".2"); err != nil {
		t.Errorf("expected rotated .2: %v", err)
	}
	if _, err := os.Stat(base + ".3"); err == nil {
		t.Error(".3 should have been dropped (keep=2)")
	}
	if _, err := docs.Get("missing", &got); err != nil {
		t.Errorf("Get missing returned error: %v", err)
	}
}

func TestDocsLegacyPlainJSONFallback(t *testing.T) {
	db, _ := Open(t.TempDir())
	docs := db.Docs()
	os.MkdirAll(filepath.Join(db.Dir(), "docs"), 0o700)
	legacy := filepath.Join(db.Dir(), "docs", "hosts.json")
	os.WriteFile(legacy, []byte(`{"n":7}`), 0o600)
	var got struct {
		N int `json:"n"`
	}
	ok, err := docs.Get("hosts", &got)
	if err != nil || !ok || got.N != 7 {
		t.Fatalf("legacy fallback failed: ok=%v err=%v n=%d", ok, err, got.N)
	}
}

func TestWriteReadJSONGz(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "browser.json.gz")
	type doc struct {
		URL string `json:"url"`
	}
	if err := WriteJSONGz(p, doc{URL: "https://x"}, 3); err != nil {
		t.Fatal(err)
	}
	assertGzip(t, p)
	var got doc
	ok, err := ReadJSONGz(p, &got)
	if err != nil || !ok || got.URL != "https://x" {
		t.Fatalf("round trip failed: ok=%v err=%v url=%q", ok, err, got.URL)
	}
	// Missing file -> ok=false, no error.
	if ok, err := ReadJSONGz(filepath.Join(dir, "none.json.gz"), &got); ok || err != nil {
		t.Fatalf("missing: ok=%v err=%v", ok, err)
	}
	// Legacy plain sibling (browser.json) read when .gz absent.
	legacy := filepath.Join(dir, "legacy.json")
	os.WriteFile(legacy, []byte(`{"url":"plain"}`), 0o600)
	got = doc{}
	if ok, err := ReadJSONGz(legacy+".gz", &got); !ok || err != nil || got.URL != "plain" {
		t.Fatalf("legacy sibling: ok=%v err=%v url=%q", ok, err, got.URL)
	}
}

func TestSafeName(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "x..y", "../etc"} {
		if safeName(bad) {
			t.Errorf("safeName(%q) should be false", bad)
		}
	}
	for _, ok := range []string{"timeline", "deps", "host-registry", "a.b"} {
		if !safeName(ok) {
			t.Errorf("safeName(%q) should be true", ok)
		}
	}
	db, _ := Open(t.TempDir())
	if _, err := db.Log("../escape", LogConfig{}); err == nil {
		t.Error("Log should reject a traversing name")
	}
}

// --- helpers ---

func assertGzip(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		t.Fatalf("%s is not gzip (magic % x)", path, b[:min(2, len(b))])
	}
}

func tarGzNames(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("archive not gzip: %v", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	var names []string
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, hdr.Name)
	}
	sort.Strings(names)
	return names
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
