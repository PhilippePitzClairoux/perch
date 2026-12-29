// Package detect implements the detection engine: it consumes decoded
// events, maintains per-process state via the process table and evaluates
// a set of rules that produce Alerts.
package detect

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/syscalls"
)

// Severity of an alert.
type Severity int

const (
	SevInfo Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	return [...]string{"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}[s]
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity parses a severity name (case-insensitive).
func ParseSeverity(s string) (Severity, error) {
	for i := SevInfo; i <= SevCritical; i++ {
		if strings.EqualFold(i.String(), s) {
			return i, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q", s)
}

// Meta describes a rule.
type Meta struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	MITRE       []string `json:"mitre,omitempty"`
	Description string   `json:"-"`
}

// Finding is what a rule returns when it fires.
type Finding struct {
	Message string
	// Severity overrides the rule default when non-zero.
	Severity Severity
	// MITRE names the techniques seen if the rule covers several (default:
	// all of the rule).
	MITRE []string
	// Key distinguishes findings for deduplication (default: pid).
	Key     string
	Details map[string]any
	// Deleted says that a file it is about is not on disk any more.
	Deleted bool
	// Syscall is set for findings about a system call that are raised outside
	// the event path.
	Syscall *syscalls.Call
}

// Rule is the base interface; rules additionally implement one or more of
// the typed interfaces below to receive events.
type Rule interface{ Meta() Meta }

type ExecRule interface {
	OnExec(c *Ctx, e *event.Exec) *Finding
}
type NetRule interface {
	OnNet(c *Ctx, e *event.Net) *Finding
}
type SyscallRule interface {
	OnSyscall(c *Ctx, e *event.Syscall) *Finding
}
type FileRule interface {
	OnFile(c *Ctx, e *event.File) *Finding
}
type SecurityRule interface {
	OnSecurity(c *Ctx, e *event.Security) *Finding
}

type EnforceRule interface {
	OnEnforce(c *Ctx, e *event.Enforce) *Finding
}

// AnyRule receives every event (after the process table is updated).
type AnyRule interface {
	OnEvent(c *Ctx, e event.Event) *Finding
}

// Matcher is a rule in two steps, so that events can be compared with it on
// several cores. Match only looks at the event and at c, whose snapshot it uses
// and not Procs, which may be ahead by then. Found is called for the events that
// match, one at a time and in their order, and returns the finding if there is one.
type Matcher interface {
	Rule
	Match(c *Ctx, e event.Event) bool
	Found(c *Ctx, e event.Event) *Finding
}

// Ctx is handed to rules. It is used by one goroutine at a time.
type Ctx struct {
	Procs *proc.Table
	// Prev is the process state before this event was applied.
	Prev      proc.Process
	PrevKnown bool
	// Hostnames returns the names an address was resolved from (may be nil).
	Hostnames func(netip.Addr) []string
	// Server tells which processes belong to a web application (may be nil).
	Server func(pid uint32) bool
	// Fields is where the YAML rules keep what they looked up for this event,
	// so that it is done once and not by every rule.
	Fields any

	snap *proc.Snapshot // taken when the event was applied
}

// Snapshot returns the process of the event and its ancestors, as they were
// right after the event.
func (c *Ctx) Snapshot(h *event.Header) *proc.Snapshot {
	if c.snap == nil {
		s := c.Procs.Snapshot(h.PID, h.PPID, maxLineage)
		c.snap = &s
	}
	return c.snap
}

// Alert is a fired detection.
type Alert struct {
	Time     time.Time `json:"time"`
	Rule     Meta      `json:"rule"`
	Severity Severity  `json:"severity"`
	Message  string    `json:"message"`
	PID      uint32    `json:"pid"`
	PPID     uint32    `json:"ppid"`
	UID      uint32    `json:"uid"`
	EUID     uint32    `json:"euid"`
	Comm     string    `json:"comm"`
	Exe      string    `json:"exe,omitempty"`
	// Deleted says that the file of the program, or the one that the alert is
	// about, was not on disk any more.
	Deleted  bool     `json:"deleted,omitempty"`
	Cmdline  string   `json:"cmdline,omitempty"`
	Ancestry []string `json:"ancestry,omitempty"`
	// AncestryInfo is the structured lineage (the process and its parents),
	// carrying each one's command line, image and identity so the UI can show
	// how the process was launched without a second lookup.
	AncestryInfo []ProcInfo     `json:"ancestry_info,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
	Event        event.Event    `json:"event,omitempty"`
	// Syscall is the system call the alert is about, if it is about one.
	Syscall *syscalls.Call `json:"syscall,omitempty"`
	// Container is where the alerting process ran; nil on the host.
	Container *event.Containment `json:"container,omitempty"`
	// Excluded is set when an operator exclusion matched this alert. Such
	// alerts are suppressed from output and never drive active response, but
	// are still recorded (e.g. on the timeline) for audit.
	Excluded   bool   `json:"excluded,omitempty"`
	ExcludedBy string `json:"excluded_by,omitempty"`
}

func (a Alert) JSON() []byte {
	b, _ := json.Marshal(a)
	return b
}

// Engine evaluates rules.
type Engine struct {
	procs  *proc.Table
	rules  []Rule
	minSev Severity
	dedup  time.Duration
	// disabled holds the upper-case ids of rules that must not fire.
	disabled map[string]bool
	// byType lists, per event type, the rules that handle it.
	byType [event.TypeDNS + 1]handlers
	pipe   *pipeline // nil until Start

	mu   sync.Mutex
	seen map[string]time.Time

	alerts chan Alert
	lost   atomic.Uint64

	// exclude, if set, marks an alert as an operator exclusion. It must be
	// safe for concurrent use (it is read on the event path).
	exclude func(*Alert) (bool, string)
	private func(pid uint32, paths ...string) bool

	hostnames func(netip.Addr) []string
	server    func(pid uint32) bool
}

// SetServer installs the check whether a process belongs to a web application
// that is not known by its name. Call it before the first Handle.
func (e *Engine) SetServer(fn func(pid uint32) bool) { e.server = fn }

// SetExclude installs the exclusion predicate (hot-swappable via the closure).
func (e *Engine) SetExclude(fn func(*Alert) (bool, string)) { e.exclude = fn }

// SetPrivate installs the check whether files belong to a container alone, as
// opposed to the host. Call it before the first Handle.
func (e *Engine) SetPrivate(fn func(pid uint32, paths ...string) bool) { e.private = fn }

// SetHostnames installs the source of remote host names. Call it before the
// first Handle.
func (e *Engine) SetHostnames(fn func(netip.Addr) []string) { e.hostnames = fn }

// Options configure the engine.
type Options struct {
	MinSeverity Severity
	// Dedup suppresses identical (rule, key) alerts within this window.
	Dedup time.Duration
	// Disabled rule IDs (case-insensitive).
	Disabled []string
	// NoBuiltin drops the compiled-in Go rules.
	NoBuiltin bool
	// Extra rules, e.g. loaded from YAML files.
	Extra []Rule
}

// NewEngine builds an engine with the default rule set.
func NewEngine(procs *proc.Table, opts Options) *Engine {
	disabled := map[string]bool{}
	for _, id := range opts.Disabled {
		disabled[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	e := &Engine{
		procs:  procs,
		minSev: opts.MinSeverity,
		dedup:  opts.Dedup,
		seen:   make(map[string]time.Time),
		alerts: make(chan Alert, 1024),

		disabled: disabled,
	}
	var all []Rule
	if !opts.NoBuiltin {
		all = DefaultRules()
	}
	all = append(all, opts.Extra...)
	for _, r := range all {
		if disabled[strings.ToUpper(r.Meta().ID)] {
			continue
		}
		e.rules = append(e.rules, r)
		for _, t := range event.Types {
			if h := bind(r, t); h.fn != nil {
				hs := &e.byType[t]
				h.order = len(hs.direct) + len(hs.match)
				hs.direct = append(hs.direct, h)
			} else if h.match != nil {
				hs := &e.byType[t]
				h.order = len(hs.direct) + len(hs.match)
				hs.match = append(hs.match, h)
			}
		}
	}
	return e
}

// handler is a rule bound to one event type.
type handler struct {
	rule  Rule
	order int // among all handlers of the type
	fn    func(*Ctx, event.Event) *Finding
	match Matcher // instead of fn
}

// handlers are those of one event type.
type handlers struct {
	direct []handler // may keep state: called by Handle itself
	match  []handler
}

// bind returns r's handler for events of type t: the typed method if r has
// one, falling back to OnEvent when that returns nil. Both fn and match are nil
// if r does not handle t at all, which a rule with OnEvent can tell with Handles.
func bind(r Rule, t event.Type) handler {
	if h, ok := r.(interface{ Handles(event.Type) bool }); ok && !h.Handles(t) {
		return handler{}
	}
	if m, ok := r.(Matcher); ok {
		return handler{rule: r, match: m}
	}
	var typed func(*Ctx, event.Event) *Finding
	switch t {
	case event.TypeExec:
		if rr, ok := r.(ExecRule); ok {
			typed = func(c *Ctx, ev event.Event) *Finding { return rr.OnExec(c, ev.(*event.Exec)) }
		}
	case event.TypeNet:
		if rr, ok := r.(NetRule); ok {
			typed = func(c *Ctx, ev event.Event) *Finding { return rr.OnNet(c, ev.(*event.Net)) }
		}
	case event.TypeSyscall:
		if rr, ok := r.(SyscallRule); ok {
			typed = func(c *Ctx, ev event.Event) *Finding { return rr.OnSyscall(c, ev.(*event.Syscall)) }
		}
	case event.TypeFile:
		if rr, ok := r.(FileRule); ok {
			typed = func(c *Ctx, ev event.Event) *Finding { return rr.OnFile(c, ev.(*event.File)) }
		}
	case event.TypeSecurity:
		if rr, ok := r.(SecurityRule); ok {
			typed = func(c *Ctx, ev event.Event) *Finding { return rr.OnSecurity(c, ev.(*event.Security)) }
		}
	case event.TypeEnforce:
		if rr, ok := r.(EnforceRule); ok {
			typed = func(c *Ctx, ev event.Event) *Finding { return rr.OnEnforce(c, ev.(*event.Enforce)) }
		}
	}
	h := handler{rule: r, fn: typed}
	if ar, ok := r.(AnyRule); ok {
		h.fn = ar.OnEvent
		if typed != nil {
			h.fn = func(c *Ctx, ev event.Event) *Finding {
				if f := typed(c, ev); f != nil {
					return f
				}
				return ar.OnEvent(c, ev)
			}
		}
	}
	return h
}

// Rules returns the active rules.
func (e *Engine) Rules() []Rule { return e.rules }

// Alerts is the stream of fired alerts.
func (e *Engine) Alerts() <-chan Alert { return e.alerts }

// Close waits for the events handed to Handle and closes the alert channel.
func (e *Engine) Close() {
	if e.pipe != nil {
		e.pipe.close()
	}
	close(e.alerts)
}

// Handle updates state with ev and evaluates all rules against it. After Start,
// part of that happens after Handle returns.
func (e *Engine) Handle(ev event.Event) {
	// pid 0 is the idle task / an untranslatable pid: never a real process.
	if ev.Hdr().PID == 0 {
		return
	}
	prev, known := e.procs.Observe(ev)
	c := &Ctx{Procs: e.procs, Prev: prev, PrevKnown: known, Hostnames: e.hostnames, Server: e.server}

	// Correlation state shared by several rules.
	switch x := ev.(type) {
	case *event.Net:
		if x.Dir == event.NetConnect && !x.Dst.IsLoopback() {
			e.procs.Update(x.PID, func(p *proc.Process) { p.LastOutbound = x.Time })
		}
	case *event.Syscall:
		if x.Name == "memfd_create" {
			e.procs.Update(x.PID, func(p *proc.Process) { p.MemfdAt = x.Time })
		}
	}

	t := ev.Hdr().Type
	if int(t) >= len(e.byType) {
		return
	}
	hs := &e.byType[t]
	j := &job{ev: ev, ctx: c, rules: hs.match}
	for i := range hs.direct {
		h := &hs.direct[i]
		if f := h.fn(c, ev); f != nil {
			j.hits = append(j.hits, hit{h, f})
		}
	}
	if len(j.rules) == 0 && len(j.hits) == 0 {
		return
	}
	c.Snapshot(ev.Hdr()) // now, before the next event changes the table
	if e.pipe != nil {
		e.pipe.add(j)
		return
	}
	j.match()
	e.finish(j)
}

// Raise emits an alert produced outside the event path (e.g. periodic checks).
func (e *Engine) Raise(m Meta, f *Finding, h *event.Header) {
	if e.disabled[strings.ToUpper(m.ID)] {
		return
	}
	s := e.procs.Snapshot(h.PID, h.PPID, maxLineage)
	e.fire(m, f, h, nil, &s)
}

func (e *Engine) fire(m Meta, f *Finding, h *event.Header, ev event.Event, procs *proc.Snapshot) {
	sev := m.Severity
	if f.Severity != 0 {
		sev = f.Severity
	}
	if sev < e.minSev {
		return
	}
	if len(f.MITRE) > 0 {
		m.MITRE = f.MITRE
	}

	key := f.Key
	if key == "" {
		key = strconv.FormatUint(uint64(h.PID), 10)
	}
	ct := h.Container
	if p := procs.Self; p != nil && ct == nil && ev == nil {
		ct = p.Container // raised outside the event path
	}
	dk := m.ID + "|" + key
	if ct != nil {
		dk += "|" + ct.ID // the same path or name is another thing there
	}
	now := time.Now()
	e.mu.Lock()
	if t, ok := e.seen[dk]; ok && now.Sub(t) < e.dedup {
		e.mu.Unlock()
		return
	}
	e.seen[dk] = now
	e.mu.Unlock()

	a := Alert{
		Time:     h.Time,
		Rule:     m,
		Severity: sev,
		Message:  f.Message,
		PID:      h.PID,
		PPID:     h.PPID,
		UID:      h.UID,
		EUID:     h.EUID,
		Comm:     h.Comm,
		Details:  f.Details,
		Syscall:  f.Syscall,
		Event:    ev,

		Container: ct,
	}
	if s, ok := ev.(interface{ Call() *syscalls.Call }); ok {
		a.Syscall = s.Call()
	}
	if sev > SevLow && e.containerOnly(ct, ev) {
		// Rules on files are about the host. Containers replace their own
		// password files and the like all the time.
		a.Severity = SevLow
		a.Details = maps.Clone(f.Details)
		if a.Details == nil {
			a.Details = map[string]any{}
		}
		a.Details["lowered"] = "from " + sev.String() + ": the file belongs to the container, not the host"
	}
	if a.Time.IsZero() {
		a.Time = now
	}
	if p := procs.Self; p != nil {
		a.Exe, a.Cmdline, a.Deleted = p.Exe, p.Cmdline(), p.Deleted
	}
	if _, gone := proc.Image(h.PID); h.PID != 0 && gone {
		a.Deleted = true // since it was started
	}
	a.Deleted = a.Deleted || f.Deleted
	a.Ancestry = Lineage(procs, 6)
	// Capture the full launch chain (up to init) for the UI, not just the
	// nearest few — an alert's whole process tree is what an analyst wants.
	a.AncestryInfo = LineageDetail(procs)
	if len(a.AncestryInfo) > 0 && a.AncestryInfo[0].PID == a.PID && !f.Deleted {
		a.AncestryInfo[0].Deleted = a.Deleted
	}

	if e.exclude != nil {
		if ok, by := e.exclude(&a); ok {
			a.Excluded, a.ExcludedBy = true, by
			// Repeats of an excluded alert are only suppressed among
			// themselves: the next one with this key may not be excluded, for
			// example because it has another parent.
			xk := "excluded|" + dk
			e.mu.Lock()
			t, repeat := e.seen[xk]
			repeat = repeat && now.Sub(t) < e.dedup
			delete(e.seen, dk)
			if !repeat {
				e.seen[xk] = now
			}
			e.mu.Unlock()
			if repeat {
				return
			}
		}
	}

	select {
	case e.alerts <- a:
	default: // never block the event pipeline on a slow consumer
		e.lost.Add(1)
	}
}

// Lost returns how many alerts were dropped because too many waited in Alerts.
func (e *Engine) Lost() uint64 { return e.lost.Load() }

// containerOnly reports whether ev touches only files of container ct itself.
func (e *Engine) containerOnly(ct *event.Containment, ev event.Event) bool {
	f, ok := ev.(*event.File)
	if !ok || ct == nil || e.private == nil {
		return false
	}
	if f.Path2 != "" && f.Op != "symlink" {
		return e.private(f.PID, f.Path, f.Path2)
	}
	return e.private(f.PID, f.Path)
}

// GC prunes dedup and process state.
func (e *Engine) GC() {
	now := time.Now()
	e.procs.GC(now)
	e.mu.Lock()
	for k, t := range e.seen {
		if now.Sub(t) > e.dedup {
			delete(e.seen, k)
		}
	}
	e.mu.Unlock()
	for _, r := range e.rules {
		if g, ok := r.(interface{ GC(time.Time) }); ok {
			g.GC(now)
		}
	}
}

// Lineage renders "name(pid)" for a process and up to max of its ancestors.
func Lineage(s *proc.Snapshot, max int) []string {
	var out []string
	if p := s.Self; p != nil {
		out = append(out, fmt.Sprintf("%s(%d)", p.Name(), p.PID))
	}
	for _, a := range s.Ancestors[:min(len(s.Ancestors), max)] {
		out = append(out, fmt.Sprintf("%s(%d)", a.Name(), a.PID))
	}
	return out
}

// maxLineage bounds how far up the process tree an alert's structured ancestry
// is walked. Real launch chains are far shorter; this only guards cycles and
// runaway depth (Ancestors already de-duplicates visited pids).
const maxLineage = 64

// ProcInfo is a compact snapshot of a process for an alert's ancestry.
type ProcInfo struct {
	PID     uint32 `json:"pid"`
	PPID    uint32 `json:"ppid,omitempty"`
	UID     uint32 `json:"uid"`
	Comm    string `json:"comm,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// Parent returns the process that started the one in the alert, if known.
func (a *Alert) Parent() (ProcInfo, bool) {
	if len(a.AncestryInfo) < 2 || a.AncestryInfo[0].PID != a.PID {
		return ProcInfo{}, false
	}
	return a.AncestryInfo[1], true
}

// LineageDetail returns a process and its ancestors, nearest first, each with
// its command line — the structured form of Lineage.
func LineageDetail(s *proc.Snapshot) []ProcInfo {
	var out []ProcInfo
	if s.Self != nil {
		out = append(out, procInfo(s.Self))
	}
	for _, a := range s.Ancestors {
		out = append(out, procInfo(a))
	}
	return out
}

func procInfo(p *proc.Process) ProcInfo {
	return ProcInfo{PID: p.PID, PPID: p.PPID, UID: p.UID, Comm: p.Comm, Exe: p.Exe, Deleted: p.Deleted, Cmdline: p.Cmdline()}
}
