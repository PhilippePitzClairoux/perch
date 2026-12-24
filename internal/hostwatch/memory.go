package hostwatch

import (
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/state"
)

// Kinds of things that are remembered.
const (
	kindUSB       = "usb"        // "vendor:product|serial number"
	kindRouter    = "router"     // "interface|address"
	kindRouterMAC = "router-mac" // "interface|address|hardware address"
)

const maxRemembered = 1024 // of each kind

// memory is what was ever seen on this host, and when last. It tells what is
// new since perch last ran, for changes made while the computer was off.
type memory struct {
	mu     sync.Mutex // the state is saved by another goroutine
	seen   map[string]map[string]time.Time
	loaded bool
}

// restored reports whether there is an earlier run to compare with.
func (m *memory) restored() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loaded
}

// note remembers a thing and reports whether it was known.
func (m *memory) note(kind, thing string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]map[string]time.Time{}
	}
	s := m.seen[kind]
	if s == nil {
		s = map[string]time.Time{}
		m.seen[kind] = s
	}
	_, known := s[thing]
	if !known && len(s) >= maxRemembered {
		oldest := ""
		for k, t := range s {
			if oldest == "" || t.Before(s[oldest]) {
				oldest = k
			}
		}
		delete(s, oldest)
	}
	s[thing] = time.Now()
	return known
}

// under returns the rest of each thing that starts with prefix.
func (m *memory) under(kind, prefix string) (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.seen[kind] {
		if rest, ok := strings.CutPrefix(k, prefix); ok {
			out = append(out, rest)
		}
	}
	return out
}

// StateName implements state.Part.
func (m *Monitor) StateName() string { return "host" }

// SaveState implements state.Part.
func (m *Monitor) SaveState() any {
	m.past.mu.Lock()
	defer m.past.mu.Unlock()
	out := map[string]map[string]time.Time{}
	for kind, s := range m.past.seen {
		out[kind] = map[string]time.Time{}
		for k, t := range s {
			out[kind][k] = t
		}
	}
	return out
}

// LoadState implements state.Part. Call it before Run.
func (m *Monitor) LoadState(read func(any) error, _ state.Gap) error {
	var in map[string]map[string]time.Time
	if err := read(&in); err != nil {
		return err
	}
	m.past.mu.Lock()
	defer m.past.mu.Unlock()
	m.past.seen, m.past.loaded = in, true
	return nil
}
