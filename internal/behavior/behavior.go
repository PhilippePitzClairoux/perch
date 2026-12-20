// Package behavior adds behavioural analytics on top of the rule engine. It
// builds a per-executable statistical baseline from the live event stream —
// which child processes each program spawns, which network destinations it
// talks to — and flags behaviour that is novel for a program whose baseline is
// already mature. This catches living-off-the-land and post-exploitation
// activity (a web server spawning a shell, a daemon dialing a new port) that no
// single hand-written signature anticipates.
//
// The model is deliberately simple and explainable: frequency/rarity counting
// with an online maturity gate (a warm-up period), not an opaque classifier.
// Every anomaly states the baseline it deviated from.
package behavior

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Dim is a behavioural dimension being profiled for an executable.
type Dim string

const (
	DimChild Dim = "child" // child process comm spawned by this exe
	DimConn  Dim = "conn"  // outbound destination (proto/port) this exe used
)

type dimStat struct {
	Total  uint64            `json:"total"`  // observations in this dimension
	Values map[string]uint32 `json:"values"` // value -> count
}

// Profile is the learned baseline for one executable.
type Profile struct {
	First time.Time        `json:"first"`
	Last  time.Time        `json:"last"`
	Dims  map[Dim]*dimStat `json:"dims"`
}

// Obs reports the state of a (key, dim, value) tuple as it was just before the
// observation that produced it was recorded.
type Obs struct {
	PriorCount uint32 // times this value was seen before now
	DimTotal   uint64 // total observations in the dimension before now
	Mature     bool   // the baseline is old and populated enough to trust
	Capped     bool   // the dimension hit its cardinality cap; novelty unknown
}

// Novel reports a trustworthy first-ever occurrence: the baseline is mature,
// the value was never seen, and the dimension is not saturated (which would
// make "never seen" unreliable).
func (o Obs) Novel() bool { return o.Mature && o.PriorCount == 0 && !o.Capped }

// Config tunes the profiler.
type Config struct {
	Path        string        // persistence file ("" = memory only)
	MinObs      uint64        // observations before a dimension is mature (default 30)
	MinAge      time.Duration // and age before mature (default 15m)
	MaxProfiles int           // cap on tracked executables (default 8192)
	MaxValues   int           // cap on distinct values per dimension (default 256)
}

// Profiler maintains the baselines. All methods are safe for concurrent use.
type Profiler struct {
	mu       sync.Mutex
	profiles map[string]*Profile
	cfg      Config
	dirty    bool
}

// New creates a profiler, loading any persisted baseline from cfg.Path.
func New(cfg Config) *Profiler {
	if cfg.MinObs == 0 {
		cfg.MinObs = 30
	}
	if cfg.MinAge == 0 {
		cfg.MinAge = 15 * time.Minute // unset → default warm-up
	} else if cfg.MinAge < 0 {
		cfg.MinAge = 0 // negative → disable the age gate
	}
	if cfg.MaxProfiles == 0 {
		cfg.MaxProfiles = 8192
	}
	if cfg.MaxValues == 0 {
		cfg.MaxValues = 256
	}
	p := &Profiler{profiles: map[string]*Profile{}, cfg: cfg}
	if cfg.Path != "" {
		p.load(cfg.Path)
	}
	return p
}

// Record observes (key, dim, value) at time t and returns the pre-observation
// state, then updates the baseline. Nil-safe.
func (p *Profiler) Record(key string, dim Dim, value string, t time.Time) Obs {
	if p == nil || key == "" || value == "" {
		return Obs{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	pr := p.profiles[key]
	if pr == nil {
		if len(p.profiles) >= p.cfg.MaxProfiles {
			p.evictOldestLocked()
		}
		pr = &Profile{First: t, Dims: map[Dim]*dimStat{}}
		p.profiles[key] = pr
	}
	if t.After(pr.Last) {
		pr.Last = t
	}
	d := pr.Dims[dim]
	if d == nil {
		d = &dimStat{Values: map[string]uint32{}}
		pr.Dims[dim] = d
	}
	prior := d.Values[value]
	obs := Obs{
		PriorCount: prior,
		DimTotal:   d.Total,
		Mature:     d.Total >= p.cfg.MinObs && !pr.First.IsZero() && t.Sub(pr.First) >= p.cfg.MinAge,
	}
	if prior > 0 || len(d.Values) < p.cfg.MaxValues {
		d.Values[value] = prior + 1
	} else {
		obs.Capped = true
	}
	d.Total++
	p.dirty = true
	return obs
}

func (p *Profiler) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for k, pr := range p.profiles {
		if oldestKey == "" || pr.Last.Before(oldest) {
			oldestKey, oldest = k, pr.Last
		}
	}
	if oldestKey != "" {
		delete(p.profiles, oldestKey)
	}
}

// Stat is a reporting view of one executable's baseline.
type Stat struct {
	Key   string         `json:"key"`
	First time.Time      `json:"first"`
	Last  time.Time      `json:"last"`
	Dims  map[Dim]uint64 `json:"dims"` // dim -> total observations
	Top   map[Dim][]KV   `json:"top"`  // dim -> most frequent values
}

// KV is a value and its count, for reporting.
type KV struct {
	Value string `json:"value"`
	Count uint32 `json:"count"`
}

// Stats returns a snapshot of every profile, each dimension's totals and its
// most frequent values (up to topN). For transparency and the CLI.
func (p *Profiler) Stats(topN int) []Stat {
	if p == nil {
		return nil
	}
	if topN <= 0 {
		topN = 10
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Stat, 0, len(p.profiles))
	for key, pr := range p.profiles {
		s := Stat{Key: key, First: pr.First, Last: pr.Last, Dims: map[Dim]uint64{}, Top: map[Dim][]KV{}}
		for dim, d := range pr.Dims {
			s.Dims[dim] = d.Total
			s.Top[dim] = topValues(d.Values, topN)
		}
		out = append(out, s)
	}
	return out
}

func topValues(m map[string]uint32, n int) []KV {
	kvs := make([]KV, 0, len(m))
	for v, c := range m {
		kvs = append(kvs, KV{v, c})
	}
	// selection of top n by count
	for i := 0; i < len(kvs) && i < n; i++ {
		max := i
		for j := i + 1; j < len(kvs); j++ {
			if kvs[j].Count > kvs[max].Count {
				max = j
			}
		}
		kvs[i], kvs[max] = kvs[max], kvs[i]
	}
	if len(kvs) > n {
		kvs = kvs[:n]
	}
	return kvs
}

// Len returns the number of tracked executables.
func (p *Profiler) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.profiles)
}

type persisted struct {
	Version  int                 `json:"version"`
	Saved    time.Time           `json:"saved"`
	Profiles map[string]*Profile `json:"profiles"`
}

func (p *Profiler) load(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var f persisted
	if json.Unmarshal(b, &f) == nil && f.Profiles != nil {
		p.profiles = f.Profiles
	}
}

// Save persists the baseline atomically if it changed since the last save.
func (p *Profiler) Save() error {
	if p == nil || p.cfg.Path == "" {
		return nil
	}
	p.mu.Lock()
	if !p.dirty {
		p.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(persisted{Version: 1, Saved: time.Now(), Profiles: p.profiles})
	p.dirty = false
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.cfg.Path), 0o700); err != nil {
		return err
	}
	tmp := p.cfg.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p.cfg.Path)
}
