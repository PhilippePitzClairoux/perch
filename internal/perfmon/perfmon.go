// Package perfmon measures what perch itself costs: the CPU and memory of the
// process, how well it keeps up with the events, and the time the kernel spends
// in its eBPF programs. It feeds the Performance tab of the web console.
package perfmon

import (
	"context"
	"io"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	interval = 5 * time.Second
	// firstDelta is how soon after the first look at the programs the second
	// follows, because a rate needs two.
	firstDelta = time.Second
	// watchFor is how long after the last request the programs are still timed.
	watchFor   = 20 * time.Second
	maxHistory = int(time.Hour / interval)
)

// Hook tells what an eBPF program is called and attached to.
type Hook struct{ Name, Attach string }

// Config says where the numbers come from. Every function may be nil.
type Config struct {
	Programs []ebpf.ProgramID
	Hooks    map[string]Hook                         // by the first 15 characters of the name
	Drops    func() uint64                           // events lost because the ring buffer was full
	Ring     func() (used, size int)                 // bytes in the ring buffer
	Queue    func() (used, size int)                 // events waiting for the detection engine
	Scans    func() (used, size int, dropped uint64) // files waiting for the scanner
}

// Usage is how full something is.
type Usage struct {
	Used int `json:"used"`
	Size int `json:"size"`
}

// Point is one measurement in the history.
type Point struct {
	Time   int64    `json:"t"`    // unix milliseconds
	CPU    float64  `json:"cpu"`  // percent of one core
	BPF    *float64 `json:"bpf"`  // likewise, or null if the programs were not timed
	RSS    uint64   `json:"rss"`  // bytes
	Heap   uint64   `json:"heap"` // bytes
	Events float64  `json:"events"`
	Drops  uint64   `json:"drops"` // lost since the previous point
}

// Program is the cost of one eBPF program.
type Program struct {
	ID     uint32 `json:"id"`
	Name   string `json:"name"`
	Attach string `json:"attach,omitempty"`
	Type   string `json:"type,omitempty"`
	Memory uint64 `json:"memory"`
	Missed uint64 `json:"missed"` // runs skipped because of recursion
	Gone   bool   `json:"gone,omitempty"`
	// The rates cover the last interval, and are null before there is one.
	Runs  *float64 `json:"runs"` // per second
	AvgNS *float64 `json:"avg_ns"`
	CPU   *float64 `json:"cpu"` // percent of one core
}

// Map is an eBPF map.
type Map struct {
	ID         uint32 `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	MaxEntries uint32 `json:"max_entries"`
	Memory     uint64 `json:"memory"`
	Count      int    `json:"count"` // more than 1 if this stands for several
}

// BPF is the state of the eBPF side.
type BPF struct {
	Timed    bool      `json:"timed"`
	Error    string    `json:"error,omitempty"`
	CPU      *float64  `json:"cpu"`
	Runs     *float64  `json:"runs"`
	Memory   uint64    `json:"memory"`
	Programs []Program `json:"programs"`
	Maps     []Map     `json:"maps"`
}

// Report is the answer of /api/perf.
type Report struct {
	Time     time.Time `json:"time"`
	Uptime   float64   `json:"uptime"` // seconds
	Cores    int       `json:"cores"`
	Memory   uint64    `json:"memory"` // of the machine, in bytes
	Process  Process   `json:"process"`
	Events   uint64    `json:"events"` // handled since the start
	Drops    uint64    `json:"drops"`
	Ring     *Usage    `json:"ring,omitempty"`
	Queue    *Usage    `json:"queue,omitempty"`
	Scans    *Usage    `json:"scans,omitempty"`
	ScanDrop uint64    `json:"scans_dropped"`
	BPF      BPF       `json:"bpf"`
	History  []Point   `json:"history"`
}

// Monitor takes the measurements. A nil one ignores every call.
type Monitor struct {
	cfg    Config
	start  time.Time
	events atomic.Uint64
	viewed atomic.Int64 // when the report was last asked for, in unix nanoseconds
	wake   chan struct{}

	mu      sync.Mutex
	stopped bool
	last    Report
	prev    counters
	timing  io.Closer // while open, the kernel times the programs
	bpf     bpfReader
}

// counters are the running totals of the previous measurement.
type counters struct {
	at     time.Time
	cpu    time.Duration
	events uint64
	drops  uint64
}

// New returns a monitor that measures once Run is called.
func New(cfg Config) *Monitor {
	return &Monitor{cfg: cfg, start: time.Now(), wake: make(chan struct{}, 1), bpf: bpfReader{hooks: cfg.Hooks}}
}

// Event counts an event that perch handled.
func (m *Monitor) Event() {
	if m != nil {
		m.events.Add(1)
	}
}

// Run measures until ctx is done.
func (m *Monitor) Run(ctx context.Context) {
	defer m.Stop()
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		}
		if m.sample(time.Now()) {
			t.Reset(firstDelta)
		} else {
			t.Reset(interval)
		}
	}
}

// Stop ends the measurements. Call it before closing what Config reads: it
// returns only when nothing uses that any more.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	m.stopTiming()
}

// Report returns the last measurement, and has the programs timed for a while.
func (m *Monitor) Report() Report {
	now := time.Now()
	if was := m.viewed.Swap(now.UnixNano()); now.Sub(time.Unix(0, was)) > watchFor {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.last
	r.History = append([]Point{}, r.History...)
	return r
}

// Lost returns how many events were lost, without having the programs timed.
func (m *Monitor) Lost() uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last.Drops
}

func (m *Monitor) stopTiming() {
	if m.timing != nil {
		m.timing.Close()
		m.timing = nil
	}
}

// sample takes one measurement. It reports whether it was the first look at the
// programs, so that another has to follow soon.
func (m *Monitor) sample(now time.Time) (first bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return false
	}
	c := counters{at: now, cpu: cpuTime(), events: m.events.Load()}
	r := Report{Time: now, Uptime: now.Sub(m.start).Seconds(), Cores: runtime.NumCPU(), Memory: machineMemory(),
		Process: readProcess(), Events: c.events, History: m.last.History}
	if m.cfg.Drops != nil {
		c.drops = m.cfg.Drops()
		r.Drops = c.drops
	}
	usage := func(f func() (int, int)) *Usage {
		if f == nil {
			return nil
		}
		used, size := f()
		return &Usage{used, size}
	}
	r.Ring, r.Queue = usage(m.cfg.Ring), usage(m.cfg.Queue)
	if m.cfg.Scans != nil {
		used, size, dropped := m.cfg.Scans()
		r.Scans, r.ScanDrop = &Usage{used, size}, dropped
	}

	if now.Sub(time.Unix(0, m.viewed.Load())) <= watchFor {
		r.BPF, first = m.sampleBPF(now)
	} else {
		m.stopTiming()
		m.bpf.reset()
	}

	if secs := now.Sub(m.prev.at).Seconds(); !m.prev.at.IsZero() && secs > 0 {
		r.Process.CPU = 100 * (c.cpu - m.prev.cpu).Seconds() / secs
		p := Point{Time: now.UnixMilli(), CPU: r.Process.CPU, BPF: r.BPF.CPU, RSS: r.Process.RSS, Heap: r.Process.Heap,
			Events: float64(c.events-m.prev.events) / secs}
		if c.drops > m.prev.drops {
			p.Drops = c.drops - m.prev.drops
		}
		r.Process.Events = p.Events
		r.History = append(r.History, p)
		if n := len(r.History) - maxHistory; n > 0 {
			r.History = append([]Point(nil), r.History[n:]...)
		}
	}
	m.prev, m.last = c, r
	return first
}

func (m *Monitor) sampleBPF(now time.Time) (BPF, bool) {
	var b BPF
	b.Timed = m.timing != nil || timedAnyway()
	if !b.Timed {
		c, err := ebpf.EnableStats(unix.BPF_STATS_RUN_TIME)
		if err != nil {
			slog.Debug("time the eBPF programs", "err", err)
			b.Error = "the kernel does not time eBPF programs: " + err.Error()
		} else {
			m.timing, b.Timed = c, true
			m.bpf.reset() // what was counted before is not a rate
		}
	}
	first := m.bpf.read(m.cfg.Programs, now, &b)
	return b, first && b.Timed
}
