package rules

import (
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/mitre"
	"github.com/perch/perch/internal/state"
	"github.com/perch/perch/internal/syscalls"
)

var idRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// maxSelections bounds the selections of one rule so that OnEvent can
// cache their results in a bitmask.
const maxSelections = 64

// placeholder matches {field} in message / dedup_key templates.
var placeholder = regexp.MustCompile(`\{([a-z0-9_.]+)\}`)

// Rule is a compiled YAML rule. It implements detect.Rule and
// detect.AnyRule.
type Rule struct {
	meta       detect.Meta
	File       string
	kind       string
	types      []event.Type // empty for "any"
	selections []selection  // indexed as in cond
	cond       cond
	message    string
	dedupKey   string
	threshold  *threshold
	// Telemetry the rule needs from the kernel.
	syscalls []string
	paths    []PathSpec
	// scope restricts file events to the rule's own paths: the kernel
	// filter is shared by all rules, so other rules' prefixes reach us too.
	scope []pathScope
	// Format is "yaml" for native rules and "sigma" for imported ones.
	Format string
	// Tags are the rule's own labels (Sigma rules only).
	Tags []string
	// Harmless lists what else can cause an alert, according to the author
	// (Sigma rules only).
	Harmless []string
	// Partial says which part of the rule cannot be checked, if any.
	Partial string
}

// UsesHostnames reports whether the rule needs the names of remote hosts.
func (r *Rule) UsesHostnames() bool {
	for _, s := range r.selections {
		for _, g := range s {
			for _, m := range g {
				if m.field == "dst_host" {
					return true
				}
			}
		}
	}
	return strings.Contains(r.message+r.dedupKey, "{dst_host}")
}

// sigmaMessage is the alert text of imported rules, which have none.
func sigmaMessage(ev event.Event, res *resolver) string {
	switch ev.(type) {
	case *event.Exec:
		return "{name}: {cmdline}"
	case *event.Net:
		if _, ok := res.get("dst_host"); ok {
			return "{name} -> {dst_host} ({dst}:{dst_port})"
		}
		return "{name} -> {dst}:{dst_port}"
	case *event.DNS:
		return "{name} looked up {query} ({record_type})"
	case *event.File:
		return "{name} {op} {path}"
	case *event.Syscall:
		return "{name} called {syscall}"
	}
	return ""
}

// Syscalls returns the syscalls the rule needs emitted as events.
func (r *Rule) Syscalls() []string { return r.syscalls }

// Paths returns the path prefixes the rule needs monitored.
func (r *Rule) Paths() []PathSpec { return r.paths }

type pathScope struct {
	prefix    string
	glob      *regexp.Regexp // non-nil for patterns with * ? [
	writeOnly bool
}

func (s pathScope) match(path string) bool {
	if s.glob != nil {
		return s.glob.MatchString(path)
	}
	return strings.HasPrefix(path, s.prefix)
}

// globPrefix compiles a path glob into a regexp matching paths that start
// with it; wildcards do not cross "/".
func globPrefix(p string) *regexp.Regexp {
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '*':
			b.WriteString(`[^/]*`)
		case '?':
			b.WriteString(`[^/]`)
		case '[':
			j := strings.IndexByte(p[i:], ']')
			if j < 0 {
				b.WriteString(`\[`)
				continue
			}
			class := p[i+1 : i+j]
			if strings.HasPrefix(class, "!") {
				class = "^" + class[1:]
			}
			b.WriteString("[" + class + "]")
			i += j
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return regexp.MustCompile(b.String())
}

// inScope reports whether a file event concerns one of the rule's paths.
func (r *Rule) inScope(e *event.File) bool {
	for _, s := range r.scope {
		if s.writeOnly && !e.Write() {
			continue
		}
		if s.match(e.Path) || e.Path2 != "" && s.match(e.Path2) {
			return true
		}
	}
	return false
}

type threshold struct {
	mu       sync.Mutex // guards buckets
	count    int
	window   time.Duration
	groupBy  []string
	distinct string
	buckets  map[string]*bucket
}

type bucket struct {
	start    time.Time
	n        int
	distinct map[string]struct{}
	fired    bool
}

// Meta implements detect.Rule.
func (r *Rule) Meta() detect.Meta { return r.meta }

// Compile validates and compiles a spec.
func Compile(s Spec) (*Rule, error) {
	if !idRe.MatchString(s.ID) {
		return nil, fmt.Errorf("id %q must start with a letter and contain only letters, digits, _ . -", s.ID)
	}
	r := &Rule{
		meta:     detect.Meta{ID: s.ID, Name: s.Name, MITRE: mitre.CanonicalAll(s.MITRE), Description: s.Description, Severity: detect.SevMedium},
		kind:     strings.ToLower(s.Event),
		message:  s.Message,
		dedupKey: s.DedupKey,
		syscalls: slices.Clone(s.Syscalls),
		paths:    slices.Clone(s.Paths),
	}
	if r.meta.Name == "" {
		r.meta.Name = s.ID
	}
	if s.Severity != "" {
		sev, err := detect.ParseSeverity(s.Severity)
		if err != nil {
			return nil, err
		}
		r.meta.Severity = sev
	}
	if _, ok := eventFields[r.kind]; !ok {
		return nil, fmt.Errorf("event must be one of exec, exit, fork, net, file, syscall, enforce, any; got %q", s.Event)
	}
	if t := eventTypes[r.kind]; t != 0 {
		r.types = []event.Type{t}
	}

	for _, sc := range s.Syscalls {
		if _, ok := syscalls.Number(sc); !ok {
			return nil, fmt.Errorf("unknown syscall %q in syscalls", sc)
		}
	}
	for _, p := range s.Paths {
		if !strings.HasPrefix(p.Prefix, "/") || len(p.Prefix) >= 256 {
			return nil, fmt.Errorf("paths: prefix %q must be an absolute path shorter than 256 bytes", p.Prefix)
		}
		if _, err := filepath.Match(p.Prefix, ""); err != nil {
			return nil, fmt.Errorf("paths: bad glob %q: %w", p.Prefix, err)
		}
		sc := pathScope{prefix: p.Prefix, writeOnly: p.WriteOnly}
		if strings.ContainsAny(p.Prefix, "*?[") {
			sc.glob = globPrefix(p.Prefix)
		}
		r.scope = append(r.scope, sc)
	}

	// detection: { <name>: selection..., condition: "..." }
	d := &s.Detection
	if d.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("detection must be a mapping of selections plus a condition")
	}
	var condSrc string
	var names []string
	for i := 0; i+1 < len(d.Content); i += 2 {
		k, v := d.Content[i], d.Content[i+1]
		if k.Value == "condition" {
			if v.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: condition must be a string", v.Line)
			}
			condSrc = v.Value
			continue
		}
		if slices.Contains(names, k.Value) {
			return nil, fmt.Errorf("line %d: duplicate selection %q", k.Line, k.Value)
		}
		if k.Value == "them" || k.Value == "not" || k.Value == "and" || k.Value == "or" {
			return nil, fmt.Errorf("line %d: %q is reserved", k.Line, k.Value)
		}
		sel, err := compileSelection(r.kind, v)
		if err != nil {
			return nil, fmt.Errorf("selection %q: %w", k.Value, err)
		}
		r.selections = append(r.selections, sel)
		names = append(names, k.Value)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("detection has no selections")
	}
	if len(names) > maxSelections {
		return nil, fmt.Errorf("detection has %d selections; at most %d are allowed", len(names), maxSelections)
	}
	if condSrc == "" {
		if len(names) != 1 {
			return nil, fmt.Errorf("detection has several selections but no condition")
		}
		condSrc = names[0]
	}
	c, err := parseCondition(condSrc, names)
	if err != nil {
		return nil, err
	}
	quickFirst(c, r.selections)
	r.cond = c

	if t := s.Threshold; t != nil {
		if t.Count < 1 {
			return nil, fmt.Errorf("threshold.count must be >= 1")
		}
		w, err := time.ParseDuration(t.Window)
		if err != nil || w <= 0 {
			return nil, fmt.Errorf("threshold.window: invalid duration %q", t.Window)
		}
		for _, f := range t.GroupBy {
			if !validField(r.kind, f) {
				return nil, fmt.Errorf("threshold.group_by: unknown field %q", f)
			}
		}
		if t.Distinct != "" && !validField(r.kind, t.Distinct) {
			return nil, fmt.Errorf("threshold.distinct: unknown field %q", t.Distinct)
		}
		r.threshold = &threshold{count: t.Count, window: w, groupBy: t.GroupBy, distinct: t.Distinct, buckets: map[string]*bucket{}}
	}

	for _, tmpl := range []string{r.message, r.dedupKey} {
		for _, m := range placeholder.FindAllStringSubmatch(tmpl, -1) {
			if m[1] != "count" && !validField(r.kind, m[1]) {
				return nil, fmt.Errorf("template placeholder {%s} is not a field of event %q", m[1], r.kind)
			}
		}
	}
	return r, nil
}

// Handles reports whether r can match events of type t, so that the engine does
// not ask hundreds of rules about each event in vain.
func (r *Rule) Handles(t event.Type) bool { return len(r.types) == 0 || slices.Contains(r.types, t) }

// OnEvent implements detect.AnyRule.
func (r *Rule) OnEvent(c *detect.Ctx, ev event.Event) *detect.Finding {
	if !r.Match(c, ev) {
		return nil
	}
	return r.Found(c, ev)
}

func resolverOf(c *detect.Ctx, ev event.Event) *resolver {
	res, ok := c.Fields.(*resolver)
	if !ok || res.ev != ev {
		res = &resolver{ev: ev, ctx: c}
		c.Fields = res
	}
	return res
}

// Match implements detect.Matcher. It changes nothing but c.
func (r *Rule) Match(c *detect.Ctx, ev event.Event) bool {
	if !r.Handles(ev.Hdr().Type) {
		return false
	}
	if f, ok := ev.(*event.File); ok && len(r.scope) > 0 && !r.inScope(f) {
		return false
	}
	res := resolverOf(c, ev)
	var done, val uint64 // per-selection cache, bit i = selection i
	return r.cond.eval(func(i int) bool {
		bit := uint64(1) << i
		if done&bit == 0 {
			done |= bit
			if r.selections[i].match(res) {
				val |= bit
			}
		}
		return val&bit != 0
	})
}

// Found implements detect.Matcher: it counts a matching event and describes it,
// or returns nil while there are too few.
func (r *Rule) Found(c *detect.Ctx, ev event.Event) *detect.Finding {
	res := resolverOf(c, ev)
	f := &detect.Finding{}
	count := 1
	if t := r.threshold; t != nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		var key strings.Builder
		for _, g := range t.groupBy {
			v, _ := res.get(g)
			key.WriteString(toString(v))
			key.WriteByte(0)
		}
		k := key.String()
		now := ev.Hdr().Time
		b := t.buckets[k]
		if b == nil || now.Sub(b.start) > t.window {
			b = &bucket{start: now}
			if t.distinct != "" {
				b.distinct = map[string]struct{}{}
			}
			t.buckets[k] = b
		}
		if t.distinct != "" {
			v, _ := res.get(t.distinct)
			b.distinct[toString(v)] = struct{}{}
			b.n = len(b.distinct)
		} else {
			b.n++
		}
		if b.fired || b.n < t.count {
			return nil
		}
		b.fired = true
		count = b.n
		f.Key = strings.ReplaceAll(k, "\x00", "|")
		f.Details = map[string]any{"count": b.n, "window": t.window.String()}
	}

	msg := r.message
	if r.Format == "sigma" {
		msg = sigmaMessage(ev, res)
	}
	if msg != "" {
		f.Message = expand(msg, res, count)
	} else {
		f.Message = r.meta.Name
	}
	if r.dedupKey != "" {
		f.Key = expand(r.dedupKey, res, count)
	}
	return f
}

// GC drops expired threshold buckets; called by the engine.
func (r *Rule) GC(now time.Time) {
	if r.threshold == nil {
		return
	}
	r.threshold.mu.Lock()
	defer r.threshold.mu.Unlock()
	for k, b := range r.threshold.buckets {
		if now.Sub(b.start) > 2*r.threshold.window {
			delete(r.threshold.buckets, k)
		}
	}
}

const (
	// minSavedWindow is the shortest threshold window worth keeping: perch is
	// away for longer than that when the computer restarts.
	minSavedWindow  = time.Minute
	maxSavedBuckets = 4096
)

type savedThreshold struct {
	// Rule describes the threshold, whose counts are void once it is edited.
	Rule    string                 `json:"rule"`
	Buckets map[string]savedBucket `json:"buckets"`
}

type savedBucket struct {
	Start    time.Time `json:"start"`
	N        int       `json:"n"`
	Distinct []string  `json:"distinct,omitempty"`
	Fired    bool      `json:"fired,omitempty"`
}

func (t *threshold) String() string {
	return fmt.Sprintf("%d in %s by %q distinct %q", t.count, t.window, t.groupBy, t.distinct)
}

// StateName implements state.Part.
func (r *Rule) StateName() string { return "rule/" + r.meta.ID }

// SaveState implements state.Part: it returns the counts of the threshold.
func (r *Rule) SaveState() any {
	t := r.threshold
	if t == nil || t.window < minSavedWindow {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.buckets) == 0 {
		return nil
	}
	out := savedThreshold{Rule: t.String(), Buckets: map[string]savedBucket{}}
	for k, b := range t.buckets {
		if len(out.Buckets) >= maxSavedBuckets {
			break
		}
		out.Buckets[k] = savedBucket{b.start, b.n, slices.Sorted(maps.Keys(b.distinct)), b.fired}
	}
	return out
}

// LoadState implements state.Part. Windows keep running while perch is away.
func (r *Rule) LoadState(read func(any) error, g state.Gap) error {
	t := r.threshold
	var in savedThreshold
	if err := read(&in); err != nil {
		return err
	}
	if t == nil || in.Rule != t.String() {
		return nil
	}
	if !g.SameBoot && slices.ContainsFunc(t.groupBy, isProcessID) {
		return nil // those processes are gone, and others have their ids
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, b := range in.Buckets {
		if b.Start.After(g.Now) || g.Now.Sub(b.Start) > t.window {
			continue
		}
		nb := &bucket{start: b.Start, n: b.N, fired: b.Fired}
		if t.distinct != "" {
			nb.distinct = map[string]struct{}{}
			for _, d := range b.Distinct {
				nb.distinct[d] = struct{}{}
			}
		}
		t.buckets[k] = nb
	}
	return nil
}

func isProcessID(field string) bool {
	return field == "pid" || field == "tid" || field == "ppid" || field == "parent.pid" || field == "cgroup_id"
}

func expand(tmpl string, res *resolver, count int) string {
	return placeholder.ReplaceAllStringFunc(tmpl, func(m string) string {
		name := m[1 : len(m)-1]
		if name == "count" {
			return strconv.Itoa(count)
		}
		v, ok := res.get(name)
		if !ok && name == "module" {
			return "(name unknown)" // refused before the kernel read it
		}
		if !ok {
			return "<none>"
		}
		return toString(v)
	})
}
