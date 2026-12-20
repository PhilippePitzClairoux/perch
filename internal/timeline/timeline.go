// Package timeline keeps a durable, searchable record of everything philonitor
// observes: every raw event, every alert and every response action. Records
// are appended to an NDJSON file on disk (nothing is discarded) and also held
// in a bounded in-memory index that the local web GUI queries for
// investigation. Each record keeps the full original event/alert JSON.
package timeline

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/philonitor/philonitor/internal/detect"
	"github.com/philonitor/philonitor/internal/event"
)

// Kind classifies a record.
const (
	KindEvent    = "event"
	KindAlert    = "alert"
	KindResponse = "response"
)

// Record is one entry on the timeline. Raw holds the complete original object
// so no information is lost; the other fields are extracted for fast search
// and display.
type Record struct {
	Seq      uint64          `json:"seq"`
	Time     time.Time       `json:"time"`
	Kind     string          `json:"kind"`
	Type     string          `json:"type"`
	Severity string          `json:"severity,omitempty"`
	PID      uint32          `json:"pid,omitempty"`
	PPID     uint32          `json:"ppid,omitempty"`
	UID      uint32          `json:"uid"`
	Comm     string          `json:"comm,omitempty"`
	Summary  string          `json:"summary"`
	MITRE    []string        `json:"mitre,omitempty"`
	Excluded bool            `json:"excluded,omitempty"` // alert suppressed by an operator exclusion
	Raw      json.RawMessage `json:"raw,omitempty"`

	search string // lowercased haystack, not serialised
}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Config configures the store.
type Config struct {
	// File is the NDJSON path. Empty disables disk persistence.
	File string
	// Max is the number of records kept in memory for the GUI (default 50000).
	Max int
	// MaxFileBytes rotates the NDJSON file once it grows past this (default
	// 512 MiB; one rotation kept as .1). Zero uses the default.
	MaxFileBytes int64
	// Compress gzips the on-disk file. It is also enabled automatically when
	// File ends in ".gz". Restarts append a new gzip member (multistream), and
	// MaxFileBytes is then measured against the compressed size.
	Compress bool
}

// Store is a thread-safe timeline.
type Store struct {
	mu       sync.RWMutex
	buf      []Record // ring, oldest first
	start    int      // index of the oldest record in buf
	n        int      // number of valid records in buf
	max      int
	seq      uint64
	counts   map[string]uint64 // by type/severity, for stats
	kinds    map[string]uint64
	f        *os.File
	out      io.Writer    // where writeLine writes: f, or the gzip writer
	gz       *gzip.Writer // non-nil when compressing
	cw       *countWriter // counts compressed bytes written to f
	compress bool
	path     string
	written  int64
	maxFile  int64
}

// countWriter counts the bytes written through it (compressed size on disk).
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// New opens (or creates) a store. A nil error store is still usable as a no-op
// via its nil-safe methods, but New only returns nil on an open error.
func New(cfg Config) (*Store, error) {
	if cfg.Max <= 0 {
		cfg.Max = 50000
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = 512 << 20
	}
	s := &Store{
		buf: make([]Record, cfg.Max), max: cfg.Max,
		counts: map[string]uint64{}, kinds: map[string]uint64{},
		path: cfg.File, maxFile: cfg.MaxFileBytes,
		compress: cfg.Compress || strings.HasSuffix(cfg.File, ".gz"),
	}
	if cfg.File != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.File), 0o700); err != nil {
			return nil, err
		}
		// Load existing history into the ring so a restart keeps context.
		s.load(cfg.File)
		f, err := os.OpenFile(cfg.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		s.f = f
		if fi, err := f.Stat(); err == nil {
			s.written = fi.Size()
		}
		if s.compress {
			// Appending a fresh gzip member to an existing file is valid: gzip
			// readers decode concatenated members (multistream).
			s.cw = &countWriter{w: f, n: s.written}
			s.gz = gzip.NewWriter(s.cw)
			s.out = s.gz
		} else {
			s.out = f
		}
	}
	return s, nil
}

// Close flushes and closes the disk file.
func (s *Store) Close() error {
	if s == nil || s.f == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gz != nil {
		s.gz.Close() // writes the gzip trailer
	}
	return s.f.Close()
}

// load reads the tail of an existing NDJSON file into the ring.
func (s *Store) load(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	var src io.Reader = f
	br := bufio.NewReader(f)
	src = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return
		}
		defer gz.Close()
		src = gz
	}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r Record
		if json.Unmarshal(line, &r) != nil {
			continue
		}
		r.index()
		s.push(r)
		if r.Seq > s.seq {
			s.seq = r.Seq
		}
	}
}

// push appends to the in-memory ring and updates counts (caller holds no lock
// during load; locked elsewhere).
func (s *Store) push(r Record) {
	if s.n < s.max {
		s.buf[(s.start+s.n)%s.max] = r
		s.n++
	} else {
		s.buf[s.start] = r
		s.start = (s.start + 1) % s.max
	}
	s.kinds[r.Kind]++
	if r.Kind == KindAlert {
		s.counts[r.Severity]++
	}
	s.counts["type:"+r.Type]++
}

func (r *Record) index() {
	var b strings.Builder
	b.WriteString(r.Kind)
	b.WriteByte(' ')
	b.WriteString(r.Type)
	b.WriteByte(' ')
	b.WriteString(r.Severity)
	b.WriteByte(' ')
	b.WriteString(r.Comm)
	b.WriteByte(' ')
	b.WriteString(r.Summary)
	if r.Excluded {
		b.WriteString(" excluded")
	}
	b.WriteByte(' ')
	b.Write(r.Raw)
	r.search = strings.ToLower(b.String())
}

func (s *Store) append(r Record) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.seq++
	r.Seq = s.seq
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	r.index()
	s.push(r)
	line, err := json.Marshal(r)
	s.mu.Unlock()
	if err == nil && s.f != nil {
		s.writeLine(line)
	}
}

func (s *Store) writeLine(line []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return
	}
	if s.maxFile > 0 && s.written+int64(len(line))+1 > s.maxFile {
		s.rotateLocked()
	}
	s.out.Write(line)
	s.out.Write([]byte{'\n'})
	if s.gz != nil {
		// Flush so the record is on disk and the file stays a valid gzip
		// stream; the deflate dictionary persists across flushes, so the
		// compression ratio stays high.
		s.gz.Flush()
		s.written = s.cw.n
	} else {
		s.written += int64(len(line)) + 1
	}
}

// rotateLocked renames the current file to <path>.1 and starts a fresh one.
func (s *Store) rotateLocked() {
	if s.gz != nil {
		s.gz.Close()
	}
	s.f.Close()
	os.Rename(s.path, s.path+".1")
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_TRUNC, 0o600)
	if err != nil {
		s.f, s.out, s.gz = nil, nil, nil
		return
	}
	s.f = f
	s.written = 0
	if s.compress {
		s.cw = &countWriter{w: f}
		s.gz = gzip.NewWriter(s.cw)
		s.out = s.gz
	} else {
		s.out = f
	}
}

// AppendEvent records a raw telemetry event, preserving all of it.
func (s *Store) AppendEvent(ev event.Event) {
	if s == nil {
		return
	}
	h := ev.Hdr()
	raw, _ := json.Marshal(ev)
	s.append(Record{
		Time: h.Time, Kind: KindEvent, Type: h.Type.String(),
		PID: h.PID, PPID: h.PPID, UID: h.UID, Comm: h.Comm,
		Summary: ev.String(), Raw: raw,
	})
}

// AppendAlert records a detection.
func (s *Store) AppendAlert(a detect.Alert) {
	if s == nil {
		return
	}
	s.append(Record{
		Time: a.Time, Kind: KindAlert, Type: a.Rule.ID, Severity: strings.ToLower(a.Severity.String()),
		PID: a.PID, PPID: a.PPID, UID: a.UID, Comm: a.Comm,
		Summary: a.Message, MITRE: a.Rule.MITRE, Excluded: a.Excluded, Raw: a.JSON(),
	})
}

// AppendResponse records an active-response action (kill, quarantine, block …).
func (s *Store) AppendResponse(typ, summary string, pid uint32, raw any) {
	if s == nil {
		return
	}
	b, _ := json.Marshal(raw)
	s.append(Record{
		Time: time.Now(), Kind: KindResponse, Type: typ, PID: pid,
		Summary: summary, Raw: b,
	})
}

// Filter selects records for a query.
type Filter struct {
	Kinds       []string
	Types       []string
	MinSeverity string
	Text        string
	PID         uint32
	HasPID      bool
	Since       time.Time
	Until       time.Time
	Limit       int
	Offset      int
}

// Result is a page of matching records, newest first.
type Result struct {
	Total   int      `json:"total"`
	Matched int      `json:"matched"`
	Records []Record `json:"records"`
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func (f *Filter) match(r *Record) bool {
	if len(f.Kinds) > 0 && !contains(f.Kinds, r.Kind) {
		return false
	}
	if len(f.Types) > 0 && !contains(f.Types, r.Type) {
		return false
	}
	if f.MinSeverity != "" {
		if sevRank[r.Severity] < sevRank[f.MinSeverity] || r.Severity == "" {
			return false
		}
	}
	if f.HasPID && r.PID != f.PID {
		return false
	}
	if !f.Since.IsZero() && r.Time.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && r.Time.After(f.Until) {
		return false
	}
	if f.Text != "" && !strings.Contains(r.search, strings.ToLower(f.Text)) {
		return false
	}
	return true
}

// Query returns matching records, newest first, honouring Offset and Limit.
func (s *Store) Query(f Filter) Result {
	if s == nil {
		return Result{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	res := Result{Total: s.n}
	skipped := 0
	// Walk newest -> oldest.
	for i := s.n - 1; i >= 0; i-- {
		r := &s.buf[(s.start+i)%s.max]
		if !f.match(r) {
			continue
		}
		res.Matched++
		if skipped < f.Offset {
			skipped++
			continue
		}
		if len(res.Records) < limit {
			cp := *r
			cp.search = ""
			res.Records = append(res.Records, cp)
		}
	}
	return res
}

// Stats summarises the current in-memory contents for the GUI.
type Stats struct {
	Total      int               `json:"total"`
	Capacity   int               `json:"capacity"`
	Kinds      map[string]uint64 `json:"kinds"`
	Severities map[string]uint64 `json:"severities"`
	Types      []TypeCount       `json:"types"`
	Oldest     *time.Time        `json:"oldest,omitempty"`
	Newest     *time.Time        `json:"newest,omitempty"`
}

// TypeCount is a (type, count) pair for the stats view.
type TypeCount struct {
	Type  string `json:"type"`
	Count uint64 `json:"count"`
}

// AlertCountsByPID counts the alerts in the in-memory window per PID, so the
// process view can flag processes that have fired detections. Nil-safe.
func (s *Store) AlertCountsByPID() map[uint32]int {
	m := map[uint32]int{}
	if s == nil {
		return m
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := 0; i < s.n; i++ {
		r := &s.buf[(s.start+i)%s.max]
		if r.Kind == KindAlert && r.PID != 0 {
			m[r.PID]++
		}
	}
	return m
}

// SeriesBucket holds per-interval activity counts for the trends charts.
type SeriesBucket struct {
	T        time.Time `json:"t"`
	Event    int       `json:"event"`
	Alert    int       `json:"alert"`
	Response int       `json:"response"`
	Exec     int       `json:"exec"` // process-creation events (network/process trend)
	Net      int       `json:"net"`  // network events
	Severe   int       `json:"severe"`
}

// SeriesResult is a time-bucketed view of recent activity, oldest bucket first.
type SeriesResult struct {
	Start     time.Time      `json:"start"`
	End       time.Time      `json:"end"`
	BucketSec float64        `json:"bucket_sec"`
	Buckets   []SeriesBucket `json:"buckets"`
}

// Series buckets the in-memory records over the last window into n intervals,
// counting events, alerts, responses and the process (exec) and network (net)
// rates for the trends charts. Nil-safe.
func (s *Store) Series(window time.Duration, n int) SeriesResult {
	if n <= 0 || n > 1000 {
		n = 60
	}
	res := SeriesResult{End: time.Now()}
	if s == nil {
		return res
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.n > 0 {
		res.End = s.buf[(s.start+s.n-1)%s.max].Time
	}
	if window <= 0 {
		if s.n > 0 {
			res.Start = s.buf[s.start].Time
		} else {
			res.Start = res.End
		}
	} else {
		res.Start = res.End.Add(-window)
	}
	span := res.End.Sub(res.Start)
	if span <= 0 {
		span = time.Second
	}
	bucket := span / time.Duration(n)
	if bucket <= 0 {
		bucket = time.Second
	}
	res.BucketSec = bucket.Seconds()
	res.Buckets = make([]SeriesBucket, n)
	for i := range res.Buckets {
		res.Buckets[i].T = res.Start.Add(time.Duration(i) * bucket)
	}
	for i := 0; i < s.n; i++ {
		r := &s.buf[(s.start+i)%s.max]
		if r.Time.Before(res.Start) || r.Time.After(res.End) {
			continue
		}
		idx := int(r.Time.Sub(res.Start) / bucket)
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		b := &res.Buckets[idx]
		switch r.Kind {
		case KindEvent:
			b.Event++
			switch r.Type {
			case "exec":
				b.Exec++
			case "net":
				b.Net++
			}
		case KindAlert:
			b.Alert++
			if r.Severity == "high" || r.Severity == "critical" {
				b.Severe++
			}
		case KindResponse:
			b.Response++
		}
	}
	return res
}

// Stats returns a snapshot of counts.
func (s *Store) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := Stats{Total: s.n, Capacity: s.max, Kinds: map[string]uint64{}, Severities: map[string]uint64{}}
	for k, v := range s.kinds {
		st.Kinds[k] = v
	}
	for _, sev := range []string{"info", "low", "medium", "high", "critical"} {
		if v := s.counts[sev]; v > 0 {
			st.Severities[sev] = v
		}
	}
	for k, v := range s.counts {
		if t, ok := strings.CutPrefix(k, "type:"); ok {
			st.Types = append(st.Types, TypeCount{Type: t, Count: v})
		}
	}
	// Sort types by count desc, bubble is fine for a small set.
	for i := range st.Types {
		for j := i + 1; j < len(st.Types); j++ {
			if st.Types[j].Count > st.Types[i].Count {
				st.Types[i], st.Types[j] = st.Types[j], st.Types[i]
			}
		}
	}
	if s.n > 0 {
		o := s.buf[s.start].Time
		nw := s.buf[(s.start+s.n-1)%s.max].Time
		st.Oldest, st.Newest = &o, &nw
	}
	return st
}
