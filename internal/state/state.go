// Package state keeps what detections remember across restarts of perch and of
// the computer.
package state

import (
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"time"
)

// Gap is the time between saving and loading, when perch saw nothing.
type Gap struct {
	Saved, Now time.Time
	// SameBoot is false if the computer was restarted, or if that is unknown.
	// Process ids mean something else then.
	SameBoot bool
}

// Away is how long the gap was. It is negative if the clock was set back.
func (g Gap) Away() time.Duration { return g.Now.Sub(g.Saved) }

// Past limits a saved time to the present, in case the clock was set back:
// otherwise "not again within a day" could last for years.
func (g Gap) Past(t time.Time) time.Time {
	if t.After(g.Now) {
		return g.Now
	}
	return t
}

// Part is a detection with something to remember. Both methods run on the
// goroutine that handles events.
type Part interface {
	// StateName identifies the part in the file.
	StateName() string
	// SaveState returns what to save as JSON, or nil for nothing.
	SaveState() any
	// LoadState takes over what SaveState returned earlier; read decodes it.
	LoadState(read func(v any) error, g Gap) error
}

// Doc is the content of the file.
type Doc struct {
	Version int                        `json:"version"`
	Saved   time.Time                  `json:"saved"`
	Boot    string                     `json:"boot"`
	Parts   map[string]json.RawMessage `json:"parts"`
}

const (
	version = 1
	// maxAge is when a saved state no longer says anything about the present.
	maxAge = 90 * 24 * time.Hour
)

// Set is the parts of the running perch.
type Set struct {
	old   Doc
	gap   Gap
	parts []Part
}

// New returns a set that restores its parts from old, the zero Doc if there is
// none.
func New(old Doc) *Set { return newSet(old, time.Now(), bootID()) }

func newSet(old Doc, now time.Time, boot string) *Set {
	s := &Set{old: old, gap: Gap{Saved: old.Saved, Now: now, SameBoot: boot != "" && boot == old.Boot}}
	if old.Version != version || s.gap.Away() > maxAge {
		s.old.Parts = nil
	}
	return s
}

// Add restores p, and includes it in Doc from now on.
func (s *Set) Add(p Part) {
	s.parts = append(s.parts, p)
	raw, ok := s.old.Parts[p.StateName()]
	if !ok {
		return
	}
	if err := p.LoadState(func(v any) error { return json.Unmarshal(raw, v) }, s.gap); err != nil {
		slog.Warn("a detection starts over: its saved state is unreadable", "detection", p.StateName(), "err", err)
	}
}

// Doc collects the present state of all parts.
func (s *Set) Doc() Doc {
	d := Doc{Version: version, Saved: time.Now(), Boot: bootID(), Parts: map[string]json.RawMessage{}}
	for _, p := range s.parts {
		v := p.SaveState()
		if v == nil {
			continue
		}
		raw, err := json.Marshal(v)
		if err != nil {
			slog.Warn("the state of a detection cannot be saved", "detection", p.StateName(), "err", err)
			continue
		}
		d.Parts[p.StateName()] = raw
	}
	return d
}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}
