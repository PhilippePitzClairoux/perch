package detect

import (
	"fmt"
	"time"

	"github.com/philonitor/philonitor/internal/event"
)

// RateMonitor turns cumulative per-process syscall counters (read from the
// kernel) into rates and raises SYSCALL_FLOOD when a process exceeds a
// threshold. It is driven by periodic polling rather than events.
type RateMonitor struct {
	engine    *Engine
	threshold float64 // syscalls per second
	last      map[uint32]uint64
	lastAt    time.Time
}

// SyscallFloodMeta describes the alert raised by RateMonitor.
var SyscallFloodMeta = Meta{ID: "SYSCALL_FLOOD", Name: "Abnormal syscall rate", Severity: SevLow,
	MITRE: []string{"T1499", "T1110"}}

// NewRateMonitor returns a monitor alerting above threshold syscalls/sec.
func NewRateMonitor(e *Engine, threshold float64) *RateMonitor {
	return &RateMonitor{engine: e, threshold: threshold, last: map[uint32]uint64{}}
}

// Rate is a per-process syscall rate sample.
type Rate struct {
	PID   uint32
	Comm  string
	Rate  float64
	Total uint64
}

// Sample ingests the current counters and returns per-pid rates.
func (m *RateMonitor) Sample(counts map[uint32]uint64, now time.Time) []Rate {
	var out []Rate
	if !m.lastAt.IsZero() {
		dt := now.Sub(m.lastAt).Seconds()
		for pid, n := range counts {
			p, known := m.engine.procs.Get(pid)
			prev, ok := m.last[pid]
			span := dt
			if !ok {
				// New since the last sample: count from zero over its lifetime.
				prev = 0
				if known && p.Start.After(m.lastAt) {
					span = now.Sub(p.Start).Seconds()
				}
			}
			if n < prev || span <= 0.2 {
				continue
			}
			r := Rate{PID: pid, Rate: float64(n-prev) / span, Total: n}
			if known {
				r.Comm = p.Name()
			}
			out = append(out, r)
			if m.threshold > 0 && r.Rate > m.threshold {
				h := &event.Header{Time: now, PID: pid, Comm: r.Comm}
				if known {
					h.PPID, h.UID, h.EUID, h.Comm = p.PPID, p.UID, p.EUID, p.Comm
				}
				sev := SevLow
				if r.Rate > 5*m.threshold {
					sev = SevMedium
				}
				m.engine.Raise(SyscallFloodMeta, &Finding{
					Message:  fmt.Sprintf("%.0f syscalls/s (threshold %.0f)", r.Rate, m.threshold),
					Severity: sev,
					Details:  map[string]any{"rate": int64(r.Rate)},
				}, h)
			}
		}
	}
	m.last, m.lastAt = counts, now
	return out
}
