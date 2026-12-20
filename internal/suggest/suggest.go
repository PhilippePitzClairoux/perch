// Package suggest proposes exclusions automatically. Recurring alerts that
// look like benign noise — the same rule firing again and again for the same
// program — are good exclusion candidates. suggest aggregates them, either
// offline from the timeline file (for "philonitor exclude suggest") or live
// from the alert stream (for runtime hints), and never applies anything on its
// own: an operator always reviews and confirms.
package suggest

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/philonitor/philonitor/internal/exclude"
)

// Candidate is a proposed exclusion with the evidence behind it.
type Candidate struct {
	Rule  string    `json:"rule"`
	Exe   string    `json:"exe,omitempty"`
	Comm  string    `json:"comm,omitempty"`
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Exclusion renders the candidate as an exclusion entry.
func (c Candidate) Exclusion() exclude.Exclusion {
	e := exclude.Exclusion{
		Reason: "auto-suggested from " + itoa(c.Count) + " alerts",
		Rules:  []string{c.Rule},
		Added:  time.Now(),
	}
	if c.Exe != "" {
		e.Exe = []string{c.Exe}
	} else if c.Comm != "" {
		e.Comm = []string{c.Comm}
	}
	return e
}

// suggestable reports whether a rule should ever be auto-suggested for
// exclusion. Tamper, self-protection, malware-identity and kernel-integrity
// signals are deliberately never proposed — silencing those is almost always
// the wrong move, so an operator must exclude them by hand if truly needed.
func suggestable(rule string) bool {
	if rule == "" {
		return false
	}
	deny := []string{
		"SELF_", "SENSOR_", "BPF_", "ENFORCEMENT_", "HIDDEN_", "KERNEL_TAINTED",
		"LD_PRELOAD", "INTEL_", "YARA_", "BINARY_MODIFIED", "UNSIGNED_KERNEL_MODULE",
		"PROCESS_IMAGE_DELETED", "MONITOR_STOP",
	}
	for _, p := range deny {
		if strings.HasPrefix(rule, p) {
			return false
		}
	}
	return true
}

type agg struct {
	rule, exe, comm string
	count           int
	first, last     time.Time
}

func groupKey(rule, exe, comm string) (string, string, string) {
	// Group by exe when known (path-stable), else by comm.
	if exe != "" {
		return rule + "\x00exe\x00" + exe, exe, ""
	}
	return rule + "\x00comm\x00" + comm, "", comm
}

// alertLine is the minimal timeline NDJSON shape suggest needs.
type alertLine struct {
	Kind     string    `json:"kind"`
	Type     string    `json:"type"`
	Comm     string    `json:"comm"`
	Time     time.Time `json:"time"`
	Excluded bool      `json:"excluded"`
	Raw      struct {
		Exe string `json:"exe"`
	} `json:"raw"`
}

// FromTimeline reads the NDJSON timeline at path and returns exclusion
// candidates for alerts that fired at least min times, ignoring alerts already
// excluded and any that the current exclusion set (cur, may be nil) covers.
func FromTimeline(path string, min int, cur *exclude.Set) ([]Candidate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var src io.Reader = f
	br := bufio.NewReader(f)
	src = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		src = gz
	}
	groups := map[string]*agg{}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var a alertLine
		if json.Unmarshal(line, &a) != nil || a.Kind != "alert" || a.Excluded {
			continue
		}
		if !suggestable(a.Type) {
			continue
		}
		exe := a.Raw.Exe
		// Skip if an existing exclusion would already cover this alert.
		if ok, _ := cur.Match(a.Type, a.Comm, exe, "", 0, 0); ok {
			continue
		}
		k, kexe, kcomm := groupKey(a.Type, exe, a.Comm)
		g := groups[k]
		if g == nil {
			g = &agg{rule: a.Type, exe: kexe, comm: kcomm, first: a.Time}
			groups[k] = g
		}
		g.count++
		if a.Time.After(g.last) {
			g.last = a.Time
		}
		if g.first.IsZero() || a.Time.Before(g.first) {
			g.first = a.Time
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var out []Candidate
	for _, g := range groups {
		if g.count >= min {
			out = append(out, Candidate{Rule: g.rule, Exe: g.exe, Comm: g.comm,
				Count: g.count, First: g.first, Last: g.last})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out, nil
}

// Tracker surfaces suggestions live from the alert stream. It proposes each
// (rule, program) pair once, when it crosses the threshold.
type Tracker struct {
	mu        sync.Mutex
	counts    map[string]int
	suggested map[string]bool
	threshold int
}

// NewTracker returns a live tracker that suggests a pair after it has fired
// threshold times (<=0 disables).
func NewTracker(threshold int) *Tracker {
	return &Tracker{counts: map[string]int{}, suggested: map[string]bool{}, threshold: threshold}
}

// Observe records one alert and returns a Candidate exactly once, when the
// (rule, program) pair first crosses the threshold. Nil-safe.
func (t *Tracker) Observe(rule, exe, comm string, at time.Time) (Candidate, bool) {
	if t == nil || t.threshold <= 0 || !suggestable(rule) {
		return Candidate{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	k, kexe, kcomm := groupKey(rule, exe, comm)
	if t.suggested[k] {
		return Candidate{}, false
	}
	t.counts[k]++
	if t.counts[k] < t.threshold {
		return Candidate{}, false
	}
	t.suggested[k] = true
	return Candidate{Rule: rule, Exe: kexe, Comm: kcomm, Count: t.counts[k], Last: at}, true
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
