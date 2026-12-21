package timeline

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/perch/perch/internal/store"
)

// NameCount is a (name, count) pair for a ranked summary list.
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Report is an aggregate summary of a timeline NDJSON file.
type Report struct {
	Path       string         `json:"path"`
	Total      int            `json:"total"`
	Kinds      map[string]int `json:"kinds"`
	Severities map[string]int `json:"severities"`
	Excluded   int            `json:"excluded"`
	TopRules   []NameCount    `json:"top_rules"` // by alert type (rule id)
	TopComms   []NameCount    `json:"top_comms"` // by process comm
	Oldest     *time.Time     `json:"oldest,omitempty"`
	Newest     *time.Time     `json:"newest,omitempty"`
}

// Summarize reads a timeline read-only and returns an aggregate report. It
// accepts either a single NDJSON file (plain or gzip) or an embedded-store
// directory (the segmented database, whole or its "events" log directory),
// scanning every segment. It never writes to or creates anything, so it is safe
// to run against a timeline a live monitor is appending to. topN bounds the
// ranked rule/comm lists (<=0 means 10).
func Summarize(path string, topN int) (Report, error) {
	if topN <= 0 {
		topN = 10
	}
	rep := Report{Path: path, Kinds: map[string]int{}, Severities: map[string]int{}}
	rules := map[string]int{}
	comms := map[string]int{}
	tally := func(line []byte) bool {
		if len(line) == 0 {
			return true
		}
		var r Record
		if json.Unmarshal(line, &r) != nil {
			return true
		}
		rep.Total++
		rep.Kinds[r.Kind]++
		if r.Severity != "" {
			rep.Severities[r.Severity]++
		}
		if r.Excluded {
			rep.Excluded++
		}
		if r.Kind == "alert" && r.Type != "" {
			rules[r.Type]++
		}
		if r.Comm != "" {
			comms[r.Comm]++
		}
		if !r.Time.IsZero() {
			if rep.Oldest == nil {
				t := r.Time
				rep.Oldest = &t
			}
			t := r.Time
			rep.Newest = &t
		}
		return true
	}

	// Directory => embedded segmented store (scanned oldest-first for a stable
	// oldest/newest span).
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		logDir, ok := store.ResolveLogDir(path)
		if !ok {
			return rep, fmt.Errorf("%s is not a perch timeline store", path)
		}
		if err := store.ScanLogDir(logDir, false, tally); err != nil {
			return rep, err
		}
		rep.TopRules = topCounts(rules, topN)
		rep.TopComms = topCounts(comms, topN)
		return rep, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return rep, err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	var src io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return rep, err
		}
		defer gz.Close()
		src = gz
	}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		tally(sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}
	rep.TopRules = topCounts(rules, topN)
	rep.TopComms = topCounts(comms, topN)
	return rep, nil
}

// topCounts ranks a name->count map, highest first, ties broken by name.
func topCounts(m map[string]int, n int) []NameCount {
	out := make([]NameCount, 0, len(m))
	for k, v := range m {
		out = append(out, NameCount{Name: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
