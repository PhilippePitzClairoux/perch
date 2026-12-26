// Package sigstatus reports which detection signatures the running monitor
// has loaded — YARA, Sigma, native YAML rules and ClamAV databases — and
// whether each set is healthy. It describes what is in memory, not what is on
// disk, and flags source files that have changed since they were loaded.
package sigstatus

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/rules"
	"github.com/perch/perch/internal/scan"
)

// State is the health of one engine.
type State string

const (
	Active   State = "active"   // loaded and in use
	Warning  State = "warning"  // in use, but with a coverage gap
	Inactive State = "inactive" // configured, but detecting nothing
	Off      State = "off"      // not configured or not compiled in
)

// Engine keys.
const (
	Yara   = "yara"
	Sigma  = "sigma"
	Native = "native"
	Clam   = "clamav"
)

const (
	staleAfter = 7 * 24 * time.Hour // age at which ClamAV's daily database is stale
	changesTTL = 30 * time.Second   // how long a disk comparison is reused
)

// Engine is the status of one signature set.
type Engine struct {
	Key      string    `json:"key"`
	Name     string    `json:"name"`
	State    State     `json:"state"`
	Problems []string  `json:"problems,omitempty"` // besides Failed
	Notes    []string  `json:"notes,omitempty"`
	Paths    []string  `json:"paths,omitempty"`
	LoadedAt time.Time `json:"loaded_at,omitzero"`
	Loaded   int       `json:"loaded"`
	Failed   int       `json:"failed"`    // could not be loaded: a coverage gap
	ByDesign int       `json:"by_design"` // skipped because out of scope
	Changes  []Change  `json:"changes,omitempty"`

	Databases []Database `json:"databases,omitempty"` // ClamAV only
}

// Database is one ClamAV database file.
type Database struct {
	clamav.FileInfo
	Usable int  `json:"usable"`
	Stale  bool `json:"stale,omitempty"`
}

// Rule is one loaded rule. ID is also the type of its alerts on the timeline.
type Rule struct {
	Engine      string   `json:"engine"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Description string   `json:"description,omitempty"`
	Source      string   `json:"source"`
	MITRE       []string `json:"mitre,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Harmless    []string `json:"harmless,omitempty"` // known false positives
	Syscalls    []string `json:"syscalls,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	// Muted says why a loaded rule cannot raise an alert, if it cannot.
	Muted string `json:"muted,omitempty"`
	// Partial says which part of the rule is not checked, if any.
	Partial string `json:"partial,omitempty"`

	needsHostnames bool
}

// Skip is a rule or rule file that was not loaded.
type Skip struct {
	Engine   string `json:"engine"`
	Source   string `json:"source"`
	Title    string `json:"title,omitempty"`
	Reason   string `json:"reason"`
	ByDesign bool   `json:"by_design,omitempty"`
}

// Report is a snapshot of every engine.
type Report struct {
	Generated time.Time `json:"generated"`
	Engines   []Engine  `json:"engines"`
	Rules     []Rule    `json:"rules"`
	Skipped   []Skip    `json:"skipped"`
}

// Config says what the monitor was asked to load.
type Config struct {
	YaraPaths, SigmaPaths, RulePaths, ClamPaths []string

	Scan        bool // the file scanner, which applies YARA and ClamAV, is on
	MinSeverity detect.Severity
	Disabled    []string // rule IDs turned off with -disable
}

type set struct {
	loadedAt time.Time
	rules    []Rule
	skipped  []Skip
}

// Tracker records what was loaded. All methods are nil-safe and may be called
// concurrently.
type Tracker struct {
	cfg      Config
	disabled map[string]bool
	now      func() time.Time

	mu        sync.Mutex
	files     map[string]*fileSet
	changed   map[string][]Change
	changedAt time.Time
	sets      map[string]set
	clam      []clamav.FileInfo
	clamAt    time.Time
	yaraErr   bool
	feedErr   bool
}

// New fingerprints the configured files. Call it before loading them, so an
// edit made during the load is reported rather than missed.
func New(cfg Config) *Tracker {
	t := &Tracker{cfg: cfg, disabled: map[string]bool{}, now: time.Now, sets: map[string]set{}}
	for _, id := range cfg.Disabled {
		t.disabled[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	yaml := walkExt(".yml", ".yaml")
	t.files = map[string]*fileSet{
		Yara:   newFileSet(cfg.YaraPaths, walkExt(".yar", ".yara")),
		Sigma:  newFileSet(cfg.SigmaPaths, yaml),
		Native: newFileSet(cfg.RulePaths, yaml),
		Clam:   newFileSet(cfg.ClamPaths, listClam),
	}
	return t
}

func (t *Tracker) rule(engine string, m detect.Meta) Rule {
	r := Rule{Engine: engine, ID: m.ID, Name: m.Name, Severity: strings.ToLower(m.Severity.String()),
		Description: m.Description, MITRE: m.MITRE}
	if m.Severity < t.cfg.MinSeverity {
		r.Muted = "below the monitor's minimum severity"
	}
	return r
}

// SetRules records the Sigma and native YAML rules.
func (t *Tracker) SetRules(rs *rules.Set) {
	if t == nil {
		return
	}
	now := t.now()
	sets := map[string]set{Sigma: {loadedAt: now}, Native: {loadedAt: now}}
	for _, r := range rs.Rules {
		key := Native
		if r.Format == "sigma" {
			key = Sigma
		}
		e := t.rule(key, r.Meta())
		e.Source, e.Tags, e.Harmless, e.Syscalls = r.File, r.Tags, r.Harmless, r.Syscalls()
		for _, p := range r.Paths() {
			e.Paths = append(e.Paths, p.Prefix)
		}
		e.Partial, e.needsHostnames = r.Partial, r.UsesHostnames()
		if t.disabled[strings.ToUpper(e.ID)] {
			e.Muted = "turned off with -disable"
		}
		s := sets[key]
		s.rules = append(s.rules, e)
		sets[key] = s
	}
	s := sets[Sigma] // native rules fail the whole load instead of being skipped
	for _, k := range rs.Skipped {
		s.skipped = append(s.skipped, Skip{Engine: Sigma, Source: k.File, Title: k.Title, Reason: k.Reason, ByDesign: k.ByDesign})
	}
	sets[Sigma] = s
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sets[Sigma], t.sets[Native] = sets[Sigma], sets[Native]
}

// HostnamesUnavailable records that remote host names cannot be learned, so
// rules on them cannot fire.
func (t *Tracker) HostnamesUnavailable() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.sets {
		for i := range s.rules {
			if r := &s.rules[i]; r.needsHostnames && r.Muted == "" {
				r.Muted = "host names are unavailable: DNS capture failed (see the log)"
			}
		}
	}
}

// Rule returns the loaded rule whose alerts have this ID.
func (t *Tracker) Rule(id string) (Rule, bool) {
	if t == nil {
		return Rule{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.sets {
		for _, r := range s.rules {
			if r.ID == id {
				return r, true
			}
		}
	}
	return Rule{}, false
}

// SetYara records the compiled YARA rules, at startup and after each refresh.
func (t *Tracker) SetYara(y *scan.Yara) {
	if t == nil {
		return
	}
	s := set{loadedAt: t.now()}
	for _, i := range y.Rules() {
		r := t.rule(Yara, i.AlertMeta())
		r.Name, r.Description = i.Name, i.Meta["description"]
		r.Source, r.Tags = i.Source, i.Tags
		if i.Private {
			r.Muted = "private: only used by other rules"
		}
		s.rules = append(s.rules, r)
	}
	for _, k := range y.Skipped() {
		s.skipped = append(s.skipped, Skip{Engine: Yara, Source: k.Source, Reason: k.Reason})
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sets[Yara], t.yaraErr = s, false
}

// YaraRefreshFailed records that new feed rules did not compile, leaving the
// previous set in use.
func (t *Tracker) YaraRefreshFailed() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.yaraErr = true
}

// SetFeedResult records the outcome of a threat-intel refresh. The error is
// not kept: it can contain a feed URL with credentials.
func (t *Tracker) SetFeedResult(err error) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.feedErr = err != nil
}

// SetClam records the ClamAV databases.
func (t *Tracker) SetClam(db *clamav.DB) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clam, t.clamAt = db.Files(), t.now()
}

// ReloadClam loads the ClamAV databases again and, if that works, records
// them in place of those before.
func (t *Tracker) ReloadClam(load func() (*clamav.DB, error)) (*clamav.DB, error) {
	if t == nil {
		return load()
	}
	files := newFileSet(t.cfg.ClamPaths, listClam)
	db, err := load()
	if err != nil {
		return nil, err
	}
	t.SetClam(db)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.files[Clam], t.changedAt = files, time.Time{}
	return db, nil
}

// Report describes the current state of every engine.
func (t *Tracker) Report() Report {
	rep := Report{Rules: []Rule{}, Skipped: []Skip{}}
	if t == nil {
		return rep
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	rep.Generated = now
	if t.changedAt.IsZero() || now.Sub(t.changedAt) >= changesTTL {
		t.changed = map[string][]Change{}
		for k, fs := range t.files {
			t.changed[k] = fs.changes()
		}
		t.changedAt = now
	}
	rep.Engines = []Engine{
		t.ruleEngine(Yara, "YARA", t.cfg.YaraPaths),
		t.ruleEngine(Sigma, "Sigma", t.cfg.SigmaPaths),
		t.ruleEngine(Native, "Perch rules", t.cfg.RulePaths),
		t.clamEngine(now),
	}
	for _, k := range []string{Yara, Sigma, Native} {
		rep.Rules = append(rep.Rules, t.sets[k].rules...)
		rep.Skipped = append(rep.Skipped, t.sets[k].skipped...)
	}
	return rep
}

func (t *Tracker) ruleEngine(key, name string, paths []string) Engine {
	s := t.sets[key]
	e := Engine{Key: key, Name: name, Paths: paths, Loaded: len(s.rules), Changes: t.changed[key]}
	muted := 0
	for _, r := range s.rules {
		if r.Muted != "" {
			muted++
		}
	}
	for _, k := range s.skipped {
		if k.ByDesign {
			e.ByDesign++
		} else {
			e.Failed++
		}
	}
	// Feed-distributed YARA rules need no path of their own.
	configured := len(paths) > 0 || len(s.rules)+len(s.skipped) > 0
	if configured {
		e.LoadedAt = s.loadedAt
	}
	if muted > 0 {
		e.Notes = append(e.Notes, fmt.Sprintf("%s loaded but cannot raise alerts", count(muted, "rule")))
	}
	if key == Yara {
		if t.yaraErr {
			e.Problems = append(e.Problems, "the last feed refresh did not compile; the previous rules are still in use")
		}
		if t.feedErr {
			e.Problems = append(e.Problems, "the last threat-intel refresh failed, so feed rules may be old or missing (see the log)")
		}
		if !scan.YaraSupported {
			e.Notes = append(e.Notes, "YARA is not compiled into this build")
			e.Problems = nil
			configured = false
		}
	}
	t.finish(&e, configured, e.Loaded > muted, key == Yara)
	return e
}

func (t *Tracker) clamEngine(now time.Time) Engine {
	e := Engine{Key: Clam, Name: "ClamAV", Paths: t.cfg.ClamPaths, Changes: t.changed[Clam]}
	for _, f := range t.clam {
		d := Database{FileInfo: f, Usable: f.Stats.Len()}
		base := strings.ToLower(filepath.Base(f.Path))
		if base == "daily.cvd" || base == "daily.cld" {
			switch {
			case f.Built.IsZero():
				e.Problems = append(e.Problems, "the daily database has no readable build date")
			case now.Sub(f.Built) > staleAfter:
				d.Stale = true
				e.Problems = append(e.Problems, fmt.Sprintf("the daily database is %d days old", int(now.Sub(f.Built).Hours()/24)))
			}
		}
		e.Loaded += d.Usable
		e.Databases = append(e.Databases, d)
	}
	configured := len(e.Paths) > 0
	if configured {
		e.LoadedAt = t.clamAt
		var s clamav.Stats
		for _, f := range t.clam {
			s.Body += f.Stats.Body
			s.Logical += f.Stats.Logical
			s.Other += f.Stats.Other
			s.Skipped += f.Stats.Skipped
		}
		e.Notes = append(e.Notes, fmt.Sprintf("%d for the contents of files, the rest are checksums", s.Body+s.Logical))
		if s.Other+s.Skipped > 0 {
			e.Notes = append(e.Notes, fmt.Sprintf("%d not used: %d for file types perch does not examine, %d of an unsupported kind",
				s.Other+s.Skipped, s.Other, s.Skipped))
		}
	}
	t.finish(&e, configured, e.Loaded > 0, true)
	return e
}

// finish adds the checks common to all engines and settles the state.
func (t *Tracker) finish(e *Engine, configured, detecting, needsScanner bool) {
	if n := len(e.Changes); n > 0 {
		e.Problems = append(e.Problems, count(n, "source file")+" changed on disk since loading; restart perch to apply")
	}
	switch {
	case !configured:
		e.State = Off
	case needsScanner && !t.cfg.Scan:
		e.State = Inactive
		e.Problems = append([]string{"file scanning is off (-scan=false), so nothing is checked against this set"}, e.Problems...)
	case !detecting:
		e.State = Inactive
		msg := "nothing was loaded from the configured paths"
		if e.Loaded > 0 {
			msg = "none of the loaded rules can raise an alert"
		}
		e.Problems = append([]string{msg}, e.Problems...)
	case e.Failed > 0 || len(e.Problems) > 0:
		e.State = Warning
	default:
		e.State = Active
	}
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}
