package dnsnames

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/state"
)

// Kind is a suspicious way of using DNS.
type Kind int

const (
	// Generated: many lookups of random-looking domains that do not exist.
	// Malware tries generated names until one belongs to its operator.
	Generated Kind = iota
	// Flux: one name that leads to many addresses in unrelated networks.
	Flux
	// Tunnel: data carried in the names below one domain.
	Tunnel
)

// Observation is something noticed in the DNS lookups.
type Observation struct {
	Kind    Kind
	Domain  string // what it is about; an example for Generated
	Message string
}

const (
	window       = time.Minute
	genNames     = 10
	fluxWindow   = 30 * time.Minute
	fluxNets     = 12 // distinct /16 (or /32 for IPv6) networks
	fluxTTL      = 600
	tunnelNames  = 40
	tunnelBytes  = 24 // average length of the part below the domain
	maxTracked   = 4096
	repeatWithin = time.Hour
)

type seenSet struct {
	start time.Time
	items map[string]struct{}
	bytes int
	fired time.Time
}

func (s *seenSet) add(item string, now time.Time, window time.Duration) bool {
	if s.items == nil || now.Sub(s.start) > window {
		s.start, s.items, s.bytes = now, map[string]struct{}{}, 0
	}
	if _, ok := s.items[item]; ok || len(s.items) >= 1024 {
		return false
	}
	s.items[item] = struct{}{}
	return true
}

func (s *seenSet) fire(now time.Time) bool {
	if !s.fired.IsZero() && now.Sub(s.fired) < repeatWithin {
		return false
	}
	s.fired = now
	return true
}

// Watcher looks for suspicious use of DNS. It is not safe for concurrent use.
type Watcher struct {
	generated map[string]*seenSet // by program
	flux      map[string]*seenSet // by name
	tunnel    map[string]*seenSet // by program and domain
}

func NewWatcher() *Watcher {
	return &Watcher{generated: map[string]*seenSet{}, flux: map[string]*seenSet{}, tunnel: map[string]*seenSet{}}
}

func track(m map[string]*seenSet, key string, now time.Time, window time.Duration) *seenSet {
	s := m[key]
	if s == nil {
		if len(m) >= maxTracked {
			for k, v := range m {
				if now.Sub(v.start) > window && now.Sub(v.fired) > repeatWithin {
					delete(m, k)
				}
			}
			if len(m) >= maxTracked {
				clear(m)
			}
		}
		s = &seenSet{}
		m[key] = s
	}
	return s
}

// Add examines an answered lookup of the program who, "" if that is unknown.
func (w *Watcher) Add(e *event.DNS, who string, now time.Time) []Observation {
	name := e.Query
	if strings.HasSuffix(name, ".arpa") || strings.HasSuffix(name, ".local") || !strings.Contains(name, ".") {
		return nil
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return nil
	}
	var out []Observation
	if e.Status == event.NXDomain && randomLabel(domain[:strings.IndexByte(domain, '.')]) {
		s := track(w.generated, who, now, window)
		if s.add(domain, now, window) && len(s.items) >= genNames && s.fire(now) {
			out = append(out, Observation{Generated, domain,
				fmt.Sprintf("%d random-looking domains that do not exist were looked up within a minute, such as %s", genNames, domain)})
		}
	}
	if sub := strings.TrimSuffix(strings.TrimSuffix(name, domain), "."); sub != "" {
		s := track(w.tunnel, who+" "+domain, now, window)
		if s.add(sub, now, window) {
			s.bytes += len(sub)
			if n := len(s.items); n >= tunnelNames && s.bytes/n >= tunnelBytes && s.fire(now) {
				out = append(out, Observation{Tunnel, domain,
					fmt.Sprintf("%d different long names below %s were looked up within a minute", n, domain)})
			}
		}
	}
	for _, r := range e.Answers {
		a, err := netip.ParseAddr(r.Data)
		if err != nil || r.Type != "A" && r.Type != "AAAA" || r.TTL > fluxTTL {
			continue
		}
		bits := 16
		if a.Is6() {
			bits = 32
		}
		pfx, _ := a.Prefix(bits)
		s := track(w.flux, name, now, fluxWindow)
		if s.add(pfx.String(), now, fluxWindow) && len(s.items) >= fluxNets && s.fire(now) {
			out = append(out, Observation{Flux, name,
				fmt.Sprintf("%s led to addresses in %d unrelated networks within %d minutes", name, len(s.items), int(fluxWindow.Minutes()))})
		}
	}
	return out
}

type savedSet struct {
	Start time.Time `json:"start,omitzero"`
	Items []string  `json:"items,omitempty"`
	Fired time.Time `json:"fired,omitzero"`
}

type savedWatcher struct {
	Generated map[string]savedSet `json:"generated"`
	Flux      map[string]savedSet `json:"flux"`
	Tunnel    map[string]savedSet `json:"tunnel"`
}

// StateName implements state.Part.
func (w *Watcher) StateName() string { return "dns" }

// SaveState implements state.Part. What was seen in the current window is kept
// for Flux only; the windows of the others are too short to outlast a restart.
func (w *Watcher) SaveState() any {
	now := time.Now()
	save := func(m map[string]*seenSet, items bool) map[string]savedSet {
		out := map[string]savedSet{}
		for k, s := range m {
			var v savedSet
			if !s.fired.IsZero() && now.Sub(s.fired) < repeatWithin {
				v.Fired = s.fired
			}
			// One network is what nearly every name leads to.
			if items && len(s.items) > 1 && now.Sub(s.start) <= fluxWindow {
				v.Start, v.Items = s.start, slices.Sorted(maps.Keys(s.items))
			}
			if !v.Fired.IsZero() || v.Items != nil {
				out[k] = v
			}
		}
		return out
	}
	return savedWatcher{save(w.generated, false), save(w.flux, true), save(w.tunnel, false)}
}

// LoadState implements state.Part.
func (w *Watcher) LoadState(read func(any) error, g state.Gap) error {
	var in savedWatcher
	if err := read(&in); err != nil {
		return err
	}
	load := func(m map[string]*seenSet, saved map[string]savedSet) {
		for k, v := range saved {
			s := &seenSet{fired: g.Past(v.Fired)}
			if len(v.Items) > 0 && !v.Start.After(g.Now) {
				s.start, s.items = v.Start, map[string]struct{}{}
				for _, i := range v.Items {
					s.items[i] = struct{}{}
				}
			}
			m[k] = s
		}
	}
	load(w.generated, in.Generated)
	load(w.flux, in.Flux)
	load(w.tunnel, in.Tunnel)
	return nil
}

// randomLabel reports whether a domain label looks generated: long, and hard
// to pronounce or mixed with digits.
func randomLabel(l string) bool {
	if len(l) < 10 || strings.HasPrefix(l, "xn--") || strings.Contains(l, "-") {
		return false
	}
	vowels, digits, run, longest, switches := 0, 0, 0, 0, 0
	digit := false
	for i, c := range l {
		isDigit := c >= '0' && c <= '9'
		if i > 0 && isDigit != digit {
			switches++
		}
		digit = isDigit
		switch {
		case isDigit:
			digits++
			run = 0
		case strings.ContainsRune("aeiouy", c):
			vowels++
			run = 0
		default:
			run++
			longest = max(longest, run)
		}
	}
	letters := len(l) - digits
	return longest >= 5 || switches >= 3 || letters >= 8 && float64(vowels) < 0.22*float64(letters)
}
