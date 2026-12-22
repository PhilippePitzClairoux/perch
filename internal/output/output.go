// Package output renders events, alerts and statistics.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/syscalls"
)

// Printer writes human-readable or JSON lines.
type Printer struct {
	mu    sync.Mutex
	w     io.Writer
	json  bool
	color bool
}

// New returns a printer. Color is enabled only for terminals in text mode.
func New(w io.Writer, jsonMode bool) *Printer {
	color := false
	if f, ok := w.(*os.File); ok && !jsonMode && os.Getenv("NO_COLOR") == "" {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			color = true
		}
	}
	return &Printer{w: w, json: jsonMode, color: color}
}

const (
	reset  = "\033[0m"
	dim    = "\033[2m"
	bold   = "\033[1m"
	red    = "\033[31m"
	yellow = "\033[33m"
	blue   = "\033[34m"
	cyan   = "\033[36m"
	bgRed  = "\033[41;97m"
)

func (p *Printer) c(code, s string) string {
	if !p.color {
		return s
	}
	return code + s + reset
}

func ts(t time.Time) string { return t.Format("15:04:05.000") }

// sanitize makes a string safe to print on one line of a terminal log.
// Control bytes (newlines, carriage returns, ANSI escapes, backspace, NUL)
// are rendered as \xNN so an attacker who controls a process name, argv or
// filename cannot inject fake log lines or terminal escape sequences that
// erase or spoof alert output. Tabs become single spaces.
func sanitize(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Event prints a raw telemetry event.
func (p *Printer) Event(ev event.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.json {
		b, err := json.Marshal(ev)
		if err != nil || len(b) < 2 {
			return
		}
		// Splice "kind" into the event object.
		fmt.Fprintf(p.w, "{\"kind\":\"event\",%s\n", b[1:])
		return
	}
	fmt.Fprintf(p.w, "%s %s\n", p.c(dim, ts(ev.Hdr().Time)), sanitize(ev.String()))
}

func (p *Printer) sevColor(s detect.Severity) string {
	switch s {
	case detect.SevCritical:
		return bgRed + bold
	case detect.SevHigh:
		return red + bold
	case detect.SevMedium:
		return yellow
	case detect.SevLow:
		return blue
	}
	return dim
}

// Alert prints a detection.
func (p *Printer) Alert(a detect.Alert) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.json {
		b, _ := json.Marshal(struct {
			Kind string `json:"kind"`
			detect.Alert
		}{"alert", a})
		fmt.Fprintln(p.w, string(b))
		return
	}
	sev := p.c(p.sevColor(a.Severity), fmt.Sprintf("[%-8s]", a.Severity))
	fmt.Fprintf(p.w, "%s %s %s %s\n", p.c(dim, ts(a.Time)), sev, p.c(bold, a.Rule.ID), sanitize(a.Message))
	fmt.Fprintf(p.w, "    pid=%d ppid=%d uid=%d euid=%d comm=%q", a.PID, a.PPID, a.UID, a.EUID, a.Comm)
	if len(a.Rule.MITRE) > 0 {
		fmt.Fprintf(p.w, " mitre=%s", strings.Join(a.Rule.MITRE, ","))
	}
	fmt.Fprintln(p.w)
	if c := a.Container; c != nil {
		fmt.Fprintf(p.w, "    container: %s\n", sanitize(strings.Join(strings.Fields(c.Runtime+" "+c.Name+" "+c.Image+" "+c.ID), " ")))
	}
	if a.Cmdline != "" {
		fmt.Fprintf(p.w, "    cmd: %s\n", sanitize(a.Cmdline))
	}
	if a.Syscall != nil {
		fmt.Fprintf(p.w, "    syscall: %s\n", sanitize(a.Syscall.String()))
	}
	if len(a.Ancestry) > 1 {
		tree := make([]string, len(a.Ancestry))
		for i, s := range a.Ancestry {
			tree[i] = sanitize(s)
		}
		fmt.Fprintf(p.w, "    tree: %s\n", p.c(cyan, strings.Join(tree, " <- ")))
	}
	for _, k := range []string{"path", "sha256", "package", "reports", "tags"} {
		if v, ok := a.Details[k]; ok {
			fmt.Fprintf(p.w, "    %s: %s\n", k, sanitize(fmt.Sprintf("%v", v)))
		}
	}
}

// AlertExcluded prints a one-line, info-level marker for an alert that an
// exclusion suppressed — a known false positive. It is dim and never triggers
// a response; use Alert (via -show-excluded) for the full detail. In JSON mode
// it emits the full alert object, which already carries excluded/excluded_by.
func (p *Printer) AlertExcluded(a detect.Alert) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.json {
		b, _ := json.Marshal(struct {
			Kind string `json:"kind"`
			detect.Alert
		}{"alert", a})
		fmt.Fprintln(p.w, string(b))
		return
	}
	by := a.ExcludedBy
	if by == "" {
		by = "exclusion"
	}
	line := fmt.Sprintf("%s [%-8s] %s false-positive comm=%q (excluded by: %s)",
		ts(a.Time), "INFO", a.Rule.ID, a.Comm, by)
	fmt.Fprintln(p.w, p.c(dim, sanitize(line)))
}

// Stats prints top syscalls and top processes by syscall rate.
func (p *Printer) Stats(global, prevGlobal map[uint64]uint64, interval time.Duration, rates []detect.Rate, procs int, top int) {
	type kv struct {
		nr uint64
		n  uint64
	}
	var sc []kv
	var total uint64
	for nr, n := range global {
		d := n - prevGlobal[nr]
		if d > 0 {
			sc = append(sc, kv{nr, d})
			total += d
		}
	}
	sort.Slice(sc, func(i, j int) bool { return sc[i].n > sc[j].n })
	sort.Slice(rates, func(i, j int) bool { return rates[i].Rate > rates[j].Rate })
	if len(sc) > top {
		sc = sc[:top]
	}
	if len(rates) > top {
		rates = rates[:top]
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	secs := interval.Seconds()
	if p.json {
		type sysRate struct {
			Name string  `json:"name"`
			Rate float64 `json:"rate"`
		}
		type procRate struct {
			PID  uint32  `json:"pid"`
			Comm string  `json:"comm"`
			Rate float64 `json:"rate"`
		}
		out := struct {
			Kind      string     `json:"kind"`
			Time      time.Time  `json:"time"`
			Total     float64    `json:"syscalls_per_sec"`
			Processes int        `json:"tracked_processes"`
			Syscalls  []sysRate  `json:"top_syscalls"`
			Procs     []procRate `json:"top_processes"`
		}{Kind: "stats", Time: time.Now(), Total: float64(total) / secs, Processes: procs}
		for _, s := range sc {
			out.Syscalls = append(out.Syscalls, sysRate{syscalls.Name(s.nr), float64(s.n) / secs})
		}
		for _, r := range rates {
			out.Procs = append(out.Procs, procRate{r.PID, r.Comm, r.Rate})
		}
		b, _ := json.Marshal(out)
		fmt.Fprintln(p.w, string(b))
		return
	}
	fmt.Fprintf(p.w, "%s %s %.0f syscalls/s, %d tracked processes\n", p.c(dim, ts(time.Now())), p.c(bold, "STATS"), float64(total)/secs, procs)
	var parts []string
	for _, s := range sc {
		parts = append(parts, fmt.Sprintf("%s=%.0f/s", syscalls.Name(s.nr), float64(s.n)/secs))
	}
	fmt.Fprintf(p.w, "    top syscalls:  %s\n", strings.Join(parts, " "))
	parts = parts[:0]
	for _, r := range rates {
		parts = append(parts, fmt.Sprintf("%s(%d)=%.0f/s", r.Comm, r.PID, r.Rate))
	}
	fmt.Fprintf(p.w, "    top processes: %s\n", strings.Join(parts, " "))
}

// Record prints a pre-formatted message (text) or a JSON object with kind.
func (p *Printer) Record(kind string, text string, v any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.json {
		b, err := json.Marshal(v)
		if err != nil || len(b) < 2 || b[0] != '{' {
			return
		}
		fmt.Fprintf(p.w, "{\"kind\":%q,%s\n", kind, b[1:])
		return
	}
	fmt.Fprintf(p.w, "%s %s\n", p.c(dim, ts(time.Now())), p.c(cyan+bold, text))
}
