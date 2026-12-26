// Package suggest proposes exclusions automatically. Recurring alerts that
// look like benign noise — the same rule firing again and again for the same
// program — are good exclusion candidates. suggest aggregates them, either
// offline from the timeline file (for "perch exclude suggest") or live
// from the alert stream (for runtime hints), and never applies anything on its
// own: an operator always reviews and confirms.
package suggest

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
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
	Container string `json:"container,omitempty"`
	// Parent lists the parent processes the alerts keep coming from, as in an
	// exclusion. It is empty if they come from all over, or are unknown.
	Parent  []string `json:"parent,omitempty"`
	Members []string `json:"members,omitempty"`
	Count   int      `json:"count"`
	// Other counts the alerts from other parents, which are not covered.
	Other int `json:"other,omitempty"`
	// Parents is how many parents were seen, if Parent is empty.
	Parents int       `json:"parents,omitempty"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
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
	e.Parent = c.Parent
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
		"LD_PRELOAD", "INTEL_", "YARA_", "CLAMAV_", "MEMORY_MATCH", "BINARY_MODIFIED", "UNSIGNED_KERNEL_MODULE",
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
	parents         map[string]*tally // "" for unknown
}

type tally struct {
	count       int
	first, last time.Time
}

func (t *tally) merge(o *tally) {
	if t.count == 0 || o.first.Before(t.first) {
		t.first = o.first
	}
	if o.last.After(t.last) {
		t.last = o.last
	}
	t.count += o.count
}

func newAgg(rule, exe, comm, image string) *agg {
	return &agg{rule: rule, exe: exe, comm: comm, container: image, parents: map[string]*tally{}}
}

func (g *agg) add(parent string, at time.Time) {
	t := g.parents[parent]
	if t == nil {
		t = &tally{}
		g.parents[parent] = t
	}
	t.merge(&tally{1, at, at})
}

// maxParents is how many parents a suggestion lists before it covers any.
const maxParents = 3

// parentValue returns how to name a parent in an exclusion, "" if unknown. That
// is its path, or for a script its name, as the path is just the interpreter's.
func parentValue(p detect.ProcInfo) string {
	v := p.Exe
	if v == "" || detect.IsInterpreter(v) && !detect.IsInterpreter(p.Comm) && !strings.HasPrefix(path.Base(v), p.Comm) {
		v = p.Comm
		if strings.Contains(v, "/") { // would be taken for a path
			return ""
		}
	}
	// A process can choose its name. It must not become a wildcard or a list.
	if strings.ContainsAny(v, "*,") || strings.TrimSpace(v) != v {
		return ""
	}
	return v
}

// chooseParents decides which parents a suggestion made from groups is for: the
// ones that cause min alerts each. all means any parent. ok is false if there
// is not enough to go by yet.
func chooseParents(groups []*agg, min int) (parents []string, all, ok bool) {
	counts := map[string]int{}
	total, most := 0, 0
	for _, g := range groups {
		for p, t := range g.parents {
			counts[p] += t.count
			total += t.count
			if p != "" {
				most = max(most, counts[p])
			}
		}
	}
	if total < min {
		return nil, false, false
	}
	known := 0
	for p, n := range counts {
		if p == "" {
			continue
		}
		known++
		if n >= min {
			parents = append(parents, p)
		}
	}
	sort.Strings(parents)
	switch {
	case len(parents) > maxParents:
		return nil, true, true
	case len(parents) > 0:
		return parents, false, true
	}
	// No single one stands out: started from all over, or it is not known.
	return nil, true, counts[""] >= min || known > maxParents && 2*most <= total
}

// candidate makes a suggestion from the alerts of one rule and image, about one
// program or several in a common directory.
func candidate(groups []*agg, min int) (Candidate, bool) {
	parents, all, ok := chooseParents(groups, min)
	if !ok {
		return Candidate{}, false
	}
	c := Candidate{Rule: groups[0].rule, Comm: groups[0].comm, Container: groups[0].container, Parent: parents}
	var sum tally
	seen := map[string]bool{}
	var paths []string
	for _, g := range groups {
		covered := false
		for p, t := range g.parents {
			if p != "" {
				seen[p] = true
			}
			if !all && !slices.Contains(parents, p) {
				c.Other += t.count
				continue
			}
			sum.merge(t)
			covered = true
		}
		if covered && g.exe != "" {
			paths = append(paths, g.exe)
		}
	}
	c.Count, c.First, c.Last = sum.count, sum.first, sum.last
	if all {
		c.Parents = len(seen)
	}
	if len(paths) == 1 {
		c.Exe = paths[0]
	} else if len(paths) > 1 {
		sort.Strings(paths)
		c.Exe, c.Members = commonDir(paths)+"/*", paths
	}
	return c, true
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
	if dis != nil {
		for _, e := range dis.entries {
			settled = append(settled, exclude.Suggestion(e))
		}
	}
	groups := map[string]*agg{}
	record := func(line []byte) {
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
		subj := exclude.Subject{Rule: a.Type, Comm: a.Comm, Exe: exe, Container: a.Container,
			ParentComm: parent.Comm, ParentExe: parent.Exe}
		if ok, _ := cur.Match(subj); ok {
			return
		}
		for _, s := range settled {
			if s.Covers(subj, image) {
				return
			}
		}
		k, kexe, kcomm := groupKey(a.Type, exe, a.Comm, image)
		g := groups[k]
		if g == nil {
			g = newAgg(a.Type, kexe, kcomm, image)
			groups[k] = g
		}
		g.add(parentValue(parent), a.Time)
	}

	// A directory is the embedded segmented store; a file is legacy NDJSON.
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		logDir, ok := store.ResolveLogDir(path)
		if !ok {
			return nil, fmt.Errorf("%s is not a perch timeline store", path)
		}
		if err := store.ScanLogDirKind(logDir, "alert", false, func(line []byte) bool { record(line); return true }); err != nil {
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
			record(sc.Bytes())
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
		cands = append(cands, groupByCommonPath(byRule[k], min)...)
	}
	for _, a := range commAggs {
		if c, ok := candidate([]*agg{a}, min); ok {
			cands = append(cands, c)
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Exe+a.Comm, b.Exe+b.Comm)) < 0
	})
	return cands, nil
}

// groupByCommonPath merges per-exe aggregates for one rule and image into a single prefix
// candidate whenever two or more program paths share a safe common directory
// (determined by the same safeAnchor/commonDir/broadDir machinery the bundle
// feature uses, so the prefix can never widen into a shared directory like
// "/usr/bin" or "/home/<user>/.local/share"). Paths that do not group stay as
// exact-path candidates.
func groupByCommonPath(exeAggs []*agg, min int) []Candidate {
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
			for _, a := range grp {
				paths = append(paths, a.exe)
			}
			if prefix := commonDir(paths); prefix != "" && !broadDir(prefix) {
				if c, ok := candidate(grp, min); ok {
					out = append(out, c)
				}
				continue
			}
		}
		for _, a := range grp { // singleton, or no safe shared prefix
			if c, ok := candidate([]*agg{a}, min); ok {
				out = append(out, c)
			}
		}
	}
	return out
}

// Tracker surfaces suggestions live from the alert stream. It proposes each
// (rule, program) pair once, when it crosses the threshold.
type Tracker struct {
	mu        sync.Mutex
	groups    map[string]*agg
	suggested map[string]bool
	threshold int
}

// NewTracker returns a live tracker that suggests a pair after it has fired
// threshold times (<=0 disables).
func NewTracker(threshold int) *Tracker {
	return &Tracker{groups: map[string]*agg{}, suggested: map[string]bool{}, threshold: threshold}
}

// Observe records one alert and returns a Candidate exactly once, when the
// (rule, program) pair first crosses the threshold. Nil-safe.
func (t *Tracker) Observe(a *detect.Alert) (Candidate, bool) {
	if t == nil || t.threshold <= 0 {
		return Candidate{}, false
	}
	image, ok := imageOf(a.Container)
	if !ok || !suggestable(a.Rule.ID) {
		return Candidate{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	k, kexe, kcomm := groupKey(a.Rule.ID, a.Exe, a.Comm, image)
	if t.suggested[k] {
		return Candidate{}, false
	}
	g := t.groups[k]
	if g == nil {
		g = newAgg(a.Rule.ID, kexe, kcomm, image)
		t.groups[k] = g
	}
	parent, _ := a.Parent()
	g.add(parentValue(parent), a.Time)
	c, ok := candidate([]*agg{g}, t.threshold)
	if ok {
		t.suggested[k] = true
		delete(t.groups, k)
	}
	return c, ok
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
