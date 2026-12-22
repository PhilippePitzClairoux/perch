// Package suggest proposes exclusions automatically. Recurring alerts that
// look like benign noise — the same rule firing again and again for the same
// program — are good exclusion candidates. suggest aggregates them, either
// offline from the timeline file (for "perch exclude suggest") or live
// from the alert stream (for runtime hints), and never applies anything on its
// own: an operator always reviews and confirms.
package suggest

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/store"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/exclude"
)

// Candidate is a proposed exclusion with the evidence behind it. When Members
// is set, the candidate groups several program paths that fired the same rule
// under one safe directory prefix: Exe is the prefix glob and Members lists the
// concrete paths it covers.
type Candidate struct {
	Rule string `json:"rule"`
	Exe  string `json:"exe,omitempty"`
	Comm string `json:"comm,omitempty"`
	// Container is the image the alerts came from; empty on the host.
	Container string    `json:"container,omitempty"`
	Members   []string  `json:"members,omitempty"`
	Count     int       `json:"count"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

// Exclusion renders the candidate as an exclusion entry.
func (c Candidate) Exclusion() exclude.Exclusion {
	reason := "auto-suggested from " + itoa(c.Count) + " alerts"
	if len(c.Members) > 0 {
		reason += " across " + itoa(len(c.Members)) + " paths"
	}
	e := exclude.Exclusion{
		Reason: reason,
		Rules:  []string{c.Rule},
		Added:  time.Now(),
	}
	if c.Exe != "" {
		e.Exe = []string{c.Exe}
	} else if c.Comm != "" {
		e.Comm = []string{c.Comm}
	}
	if c.Container != "" {
		e.Container = []string{c.Container}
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
		"PROCESS_IMAGE_DELETED", "MONITOR_STOP", "CONSOLE_",
	}
	for _, p := range deny {
		if strings.HasPrefix(rule, p) {
			return false
		}
	}
	return true
}

// imageOf returns the image to tie a suggestion to. ok is false for a
// container without one that can be relied on, for which none can be made.
func imageOf(c *event.Containment) (image string, ok bool) {
	if c == nil {
		return "", true
	}
	return c.Image, c.Verified && c.Image != ""
}

type agg struct {
	rule, exe, comm string
	container       string
	count           int
	first, last     time.Time
}

func groupKey(rule, exe, comm, container string) (string, string, string) {
	rule += "\x00" + container
	// Group by exe when known (path-stable), else by comm.
	if exe != "" {
		return rule + "\x00exe\x00" + exe, exe, ""
	}
	return rule + "\x00comm\x00" + comm, "", comm
}

// alertLine is the minimal timeline NDJSON shape suggest needs.
type alertLine struct {
	Kind      string             `json:"kind"`
	Type      string             `json:"type"`
	Comm      string             `json:"comm"`
	Time      time.Time          `json:"time"`
	Excluded  bool               `json:"excluded"`
	Container *event.Containment `json:"container"`
	Raw       struct {
		PID      uint32            `json:"pid"`
		Exe      string            `json:"exe"`
		Ancestry []detect.ProcInfo `json:"ancestry_info"`
	} `json:"raw"`
}

// FromTimeline reads the NDJSON timeline at path and returns exclusion
// candidates for alerts that fired at least min times, ignoring alerts already
// excluded, any that the current exclusion set (cur, may be nil) covers or was made for, and
// any suggestion the operator has cleared (dis, may be nil).
func FromTimeline(path string, min int, cur *exclude.Set, dis *Dismissed) ([]Candidate, error) {
	var settled []exclude.Suggestion
	for _, e := range cur.List() {
		settled = append(settled, e.Suggestions...)
	}
	groups := map[string]*agg{}
	tally := func(line []byte) {
		if len(line) == 0 {
			return
		}
		var a alertLine
		if json.Unmarshal(line, &a) != nil || a.Kind != "alert" || a.Excluded {
			return
		}
		if !suggestable(a.Type) {
			return
		}
		exe := a.Raw.Exe
		image, ok := imageOf(a.Container)
		if !ok {
			return
		}
		// Skip if an existing exclusion would already cover this alert.
		alert := detect.Alert{PID: a.Raw.PID, AncestryInfo: a.Raw.Ancestry}
		parent, _ := alert.Parent()
		if ok, _ := cur.Match(exclude.Subject{Rule: a.Type, Comm: a.Comm, Exe: exe, Container: a.Container,
			ParentComm: parent.Comm, ParentExe: parent.Exe}); ok {
			return
		}
		for _, s := range settled {
			if s.Covers(a.Type, exe, a.Comm, image) {
				return
			}
		}
		k, kexe, kcomm := groupKey(a.Type, exe, a.Comm, image)
		g := groups[k]
		if g == nil {
			g = &agg{rule: a.Type, exe: kexe, comm: kcomm, container: image, first: a.Time}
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

	// A directory is the embedded segmented store; a file is legacy NDJSON.
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		logDir, ok := store.ResolveLogDir(path)
		if !ok {
			return nil, fmt.Errorf("%s is not a perch timeline store", path)
		}
		if err := store.ScanLogDir(logDir, false, func(line []byte) bool { tally(line); return true }); err != nil {
			return nil, err
		}
	} else {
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
		sc := bufio.NewScanner(src)
		sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		for sc.Scan() {
			tally(sc.Bytes())
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}

	// Group the per-(rule,exe) aggregates by detection type, and within each
	// rule collapse program paths that share a safe common directory into one
	// prefix suggestion. Comm-only aggregates have no path to group on.
	byRule := map[string][]*agg{}
	ruleOrder := []string{}
	var commAggs []*agg
	for _, g := range groups {
		if g.exe != "" {
			k := g.rule + "\x00" + g.container
			if _, seen := byRule[k]; !seen {
				ruleOrder = append(ruleOrder, k)
			}
			byRule[k] = append(byRule[k], g)
		} else {
			commAggs = append(commAggs, g)
		}
	}
	var cands []Candidate
	for _, k := range ruleOrder {
		cands = append(cands, groupByCommonPath(byRule[k])...)
	}
	for _, a := range commAggs {
		cands = append(cands, Candidate{Rule: a.rule, Comm: a.comm, Container: a.container,
			Count: a.count, First: a.first, Last: a.last})
	}

	var out []Candidate
	for _, c := range cands {
		if c.Count < min { // below the repeat threshold (grouped count counts)
			continue
		}
		if dis.Has(c) { // operator cleared this one
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Rule < out[j].Rule
	})
	return out, nil
}

// groupByCommonPath merges per-exe aggregates for one rule and image into a single prefix
// candidate whenever two or more program paths share a safe common directory
// (determined by the same safeAnchor/commonDir/broadDir machinery the bundle
// feature uses, so the prefix can never widen into a shared directory like
// "/usr/bin" or "/home/<user>/.local/share"). Paths that do not group stay as
// exact-path candidates.
func groupByCommonPath(exeAggs []*agg) []Candidate {
	rule, container := exeAggs[0].rule, exeAggs[0].container
	anchors := map[string][]*agg{}
	order := []string{}
	for _, a := range exeAggs {
		anchor, ok := safeAnchor(a.exe)
		if !ok {
			anchor = "\x00" + a.exe // its own bucket; never merges with others
		}
		if _, seen := anchors[anchor]; !seen {
			order = append(order, anchor)
		}
		anchors[anchor] = append(anchors[anchor], a)
	}
	var out []Candidate
	for _, anchor := range order {
		grp := anchors[anchor]
		if len(grp) >= 2 {
			paths := make([]string, 0, len(grp))
			total := 0
			var first, last time.Time
			for _, a := range grp {
				paths = append(paths, a.exe)
				total += a.count
				if first.IsZero() || a.first.Before(first) {
					first = a.first
				}
				if a.last.After(last) {
					last = a.last
				}
			}
			sort.Strings(paths)
			if prefix := commonDir(paths); prefix != "" && !broadDir(prefix) {
				out = append(out, Candidate{
					Rule: rule, Container: container, Exe: prefix + "/*", Members: paths,
					Count: total, First: first, Last: last,
				})
				continue
			}
		}
		for _, a := range grp { // singleton, or no safe shared prefix
			out = append(out, Candidate{Rule: rule, Container: container, Exe: a.exe,
				Count: a.count, First: a.first, Last: a.last})
		}
	}
	return out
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
func (t *Tracker) Observe(rule, exe, comm string, ct *event.Containment, at time.Time) (Candidate, bool) {
	image, ok := imageOf(ct)
	if t == nil || t.threshold <= 0 || !suggestable(rule) || !ok {
		return Candidate{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	k, kexe, kcomm := groupKey(rule, exe, comm, image)
	if t.suggested[k] {
		return Candidate{}, false
	}
	t.counts[k]++
	if t.counts[k] < t.threshold {
		return Candidate{}, false
	}
	t.suggested[k] = true
	return Candidate{Rule: rule, Exe: kexe, Comm: kcomm, Container: image, Count: t.counts[k], Last: at}, true
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
