// Package exclude implements operator-defined exclusions (an allowlist) that
// suppress known false-positive alerts and keep active response from acting on
// trusted images. Exclusions are kept in a YAML file that can be hand-edited or
// managed with "philonitor exclude"; the monitor reloads it when it changes.
//
// An alert is excluded when it matches every criterion of any one exclusion.
// Within a criterion the values are OR-ed; an empty criterion is a wildcard.
// An exclusion with no criteria at all matches nothing (it is rejected on Add
// and ignored on load), so a blank entry can never silence everything.
package exclude

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Exclusion is one allowlist entry. All matchers that are set must match.
type Exclusion struct {
	ID      string    `yaml:"id,omitempty" json:"id,omitempty"`
	Reason  string    `yaml:"reason,omitempty" json:"reason,omitempty"`
	Rules   []string  `yaml:"rules,omitempty" json:"rules,omitempty"`     // rule IDs, glob (case-insensitive)
	Comm    []string  `yaml:"comm,omitempty" json:"comm,omitempty"`       // process comm, glob
	Exe     []string  `yaml:"exe,omitempty" json:"exe,omitempty"`         // executable/image path, glob
	Cmdline []string  `yaml:"cmdline,omitempty" json:"cmdline,omitempty"` // substring of the full command line
	PID     []uint32  `yaml:"pid,omitempty" json:"pid,omitempty"`
	UID     []uint32  `yaml:"uid,omitempty" json:"uid,omitempty"`
	Added   time.Time `yaml:"added,omitempty" json:"added,omitempty"`
}

// empty reports whether the exclusion constrains nothing (matches everything),
// which is never allowed.
func (e Exclusion) empty() bool {
	return len(e.Rules) == 0 && len(e.Comm) == 0 && len(e.Exe) == 0 &&
		len(e.Cmdline) == 0 && len(e.PID) == 0 && len(e.UID) == 0
}

// Validate rejects an exclusion that would match everything.
func (e Exclusion) Validate() error {
	if e.empty() {
		return fmt.Errorf("exclusion must set at least one of rules/comm/exe/cmdline/pid/uid")
	}
	return nil
}

// label returns a human reason for a match.
func (e Exclusion) label() string {
	switch {
	case e.Reason != "":
		return e.Reason
	case e.ID != "":
		return e.ID
	}
	var parts []string
	add := func(name string, vs []string) {
		if len(vs) > 0 {
			parts = append(parts, name+"="+strings.Join(vs, "|"))
		}
	}
	add("rules", e.Rules)
	add("comm", e.Comm)
	add("exe", e.Exe)
	add("cmdline", e.Cmdline)
	if len(parts) == 0 {
		return "exclusion"
	}
	return strings.Join(parts, " ")
}

// matches reports whether the alert fields satisfy every set criterion.
func (e Exclusion) matches(ruleID, comm, exe, cmdline string, pid, uid uint32) bool {
	if e.empty() {
		return false
	}
	if len(e.Rules) > 0 && !anyGlobFold(e.Rules, ruleID) {
		return false
	}
	if len(e.Comm) > 0 && !anyGlob(e.Comm, comm) {
		return false
	}
	if len(e.Exe) > 0 && !anyGlob(e.Exe, exe) {
		return false
	}
	if len(e.Cmdline) > 0 && !anySubstr(e.Cmdline, cmdline) {
		return false
	}
	if len(e.PID) > 0 && !anyU32(e.PID, pid) {
		return false
	}
	if len(e.UID) > 0 && !anyU32(e.UID, uid) {
		return false
	}
	return true
}

// Set is an immutable collection of exclusions, safe to share by pointer.
type Set struct {
	items []Exclusion
}

// NewSet builds a set, dropping entries that match everything.
func NewSet(items []Exclusion) *Set {
	s := &Set{}
	for _, e := range items {
		if !e.empty() {
			s.items = append(s.items, e)
		}
	}
	return s
}

// Match returns whether the alert is excluded and, if so, a reason. Nil-safe.
func (s *Set) Match(ruleID, comm, exe, cmdline string, pid, uid uint32) (bool, string) {
	if s == nil {
		return false, ""
	}
	for _, e := range s.items {
		if e.matches(ruleID, comm, exe, cmdline, pid, uid) {
			return true, e.label()
		}
	}
	return false, ""
}

// List returns a copy of the exclusions.
func (s *Set) List() []Exclusion {
	if s == nil {
		return nil
	}
	return append([]Exclusion(nil), s.items...)
}

// Len returns the number of exclusions.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.items)
}

type file struct {
	Exclusions []Exclusion `yaml:"exclusions" json:"exclusions"`
}

// Load reads a YAML exclusions file. A missing file yields an empty set.
func Load(path string) (*Set, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewSet(nil), nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return NewSet(nil), nil
	}
	var f file
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return NewSet(f.Exclusions), nil
}

// Save writes the set to a YAML file atomically (0600).
func Save(path string, items []Exclusion) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := yaml.Marshal(file{Exclusions: items})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// --- matching helpers ---

func anyU32(xs []uint32, v uint32) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func anySubstr(pats []string, s string) bool {
	for _, p := range pats {
		if p != "" && strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func anyGlob(pats []string, s string) bool {
	for _, p := range pats {
		if glob(p, s) {
			return true
		}
	}
	return false
}

func anyGlobFold(pats []string, s string) bool {
	s = strings.ToUpper(s)
	for _, p := range pats {
		if glob(strings.ToUpper(p), s) {
			return true
		}
	}
	return false
}

// glob matches a pattern with '*' wildcards (each '*' matches any run of any
// characters, including '/'). Without a '*' it is an exact match.
func glob(pat, s string) bool {
	if !strings.Contains(pat, "*") {
		return pat == s
	}
	parts := strings.Split(pat, "*")
	// Leading segment must be a prefix.
	if parts[0] != "" {
		if !strings.HasPrefix(s, parts[0]) {
			return false
		}
		s = s[len(parts[0]):]
	}
	// Trailing segment must be a suffix.
	last := parts[len(parts)-1]
	if last != "" {
		if !strings.HasSuffix(s, last) {
			return false
		}
		s = s[:len(s)-len(last)]
	}
	// Middle segments must appear in order.
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return true
}
