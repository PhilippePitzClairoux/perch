// Package exclude implements operator-defined exclusions (an allowlist) that
// suppress known false-positive alerts and keep active response from acting on
// trusted images. Exclusions are kept in a YAML file that can be hand-edited or
// managed with "perch exclude"; the monitor reloads it when it changes.
//
// An alert is excluded when it matches every criterion of any one exclusion.
// Within a criterion the values are OR-ed; an empty criterion is a wildcard.
// An exclusion with no criteria at all matches nothing (it is rejected on Add
// and ignored on load), so a blank entry can never silence everything.
package exclude

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/perch/perch/internal/event"
)

// Types of exclusions.
const (
	TypeAlert     = ""          // alerts, whatever they are about
	TypeSignature = "signature" // matches of YARA rules and ClamAV signatures, in files and memory
	TypeMemory    = "memory"    // programs whose memory is not scanned
)

// memoryRule is the ID of alerts about matches in memory, before the signature.
const memoryRule = "MEMORY_MATCH"

// Exclusion is one allowlist entry. All matchers that are set must match.
type Exclusion struct {
	ID string `yaml:"id,omitempty" json:"id,omitempty"`
	// Type is TypeAlert, TypeSignature or TypeMemory.
	Type string `yaml:"type,omitempty" json:"type,omitempty"`
	// Signatures are names of YARA rules and ClamAV signatures, glob
	// (case-insensitive). Only for TypeSignature, which needs them.
	Signatures []string `yaml:"signatures,omitempty" json:"signatures,omitempty"`
	Reason     string   `yaml:"reason,omitempty" json:"reason,omitempty"`
	Rules      []string `yaml:"rules,omitempty" json:"rules,omitempty"`     // rule IDs, glob (case-insensitive)
	Comm       []string `yaml:"comm,omitempty" json:"comm,omitempty"`       // process comm, glob
	Exe        []string `yaml:"exe,omitempty" json:"exe,omitempty"`         // executable/image path, glob
	Cmdline    []string `yaml:"cmdline,omitempty" json:"cmdline,omitempty"` // substring of the full command line
	UID        []uint32 `yaml:"uid,omitempty" json:"uid,omitempty"`
	// Parent is the process that started the one in the alert: its name, or its
	// path if the value has a slash (glob). Only the direct parent counts.
	Parent []string `yaml:"parent,omitempty" json:"parent,omitempty"`
	// Container limits the exclusion to containers, by ID, name or image (glob).
	// See UserContainer for those that were not set up by root.
	// Without it, an exclusion on exe or the path of a parent covers only the host: a path means a
	// different file in every container.
	Container []string `yaml:"container,omitempty" json:"container,omitempty"`
	// Suggestions this exclusion settled. They are not made again while it
	// exists, even if it was edited and covers less.
	Suggestions []Suggestion `yaml:"suggestions,omitempty" json:"suggestions,omitempty"`
	Added       time.Time    `yaml:"added,omitempty" json:"added,omitempty"`
}

// Suggestion identifies an automatic exclusion suggestion.
type Suggestion struct {
	Rule      string `yaml:"rule" json:"rule"`
	Exe       string `yaml:"exe,omitempty" json:"exe,omitempty"` // glob
	Comm      string `yaml:"comm,omitempty" json:"comm,omitempty"`
	Container string `yaml:"container,omitempty" json:"container,omitempty"` // image
	// Parent is as in Exclusion; empty if the suggestion is for any parent.
	Parent []string `yaml:"parent,omitempty" json:"parent,omitempty"`
}

// Covers reports whether an alert is one the suggestion was made from.
func (s Suggestion) Covers(a Subject, image string) bool {
	if s.Rule != a.Rule || s.Container != image {
		return false
	}
	if len(s.Parent) > 0 && !slices.ContainsFunc(s.Parent, a.hasParent) {
		return false
	}
	if s.Exe != "" {
		return event.Glob(s.Exe, a.Exe)
	}
	return a.Exe == "" && s.Comm == a.Comm
}

// KeepSuggestions drops suggestions about rules the exclusion does not cover:
// it was then turned into something else.
func (e *Exclusion) KeepSuggestions() {
	e.Suggestions = slices.DeleteFunc(e.Suggestions, func(s Suggestion) bool {
		return s.Rule == "" || len(e.Rules) > 0 && !anyGlobFold(e.Rules, s.Rule)
	})
}

// empty reports whether the exclusion constrains nothing (matches everything),
// which is never allowed.
func (e Exclusion) empty() bool {
	return len(e.Rules) == 0 && len(e.Comm) == 0 && len(e.Exe) == 0 &&
		len(e.Cmdline) == 0 && len(e.UID) == 0 && len(e.Parent) == 0 &&
		(len(e.Container) == 0 || slices.ContainsFunc(e.Container, func(pat string) bool {
			if _, rest, ok := UserContainer(pat); ok {
				pat = rest
			}
			return pat == "*"
		}))
}

// UserContainer splits "user=1000:nginx:*", which selects among the containers
// that this user set up without root, into the user and the rest.
func UserContainer(pat string) (uid uint32, rest string, ok bool) {
	s, ok := strings.CutPrefix(pat, "user=")
	if !ok {
		return 0, "", false
	}
	u, rest, ok := strings.Cut(s, ":")
	n, err := strconv.ParseUint(u, 10, 32)
	return uint32(n), rest, ok && err == nil && n != 0
}

// fitsContainer reports whether a container fits pat. A user can make up the
// name and image of the containers they set up, so those only count for a
// pattern that names the user.
func fitsContainer(pat string, c *event.Containment) bool {
	if uid, rest, ok := UserContainer(pat); ok {
		return !c.Verified && c.Owner == uid && c.Matches(rest)
	}
	return c.Verified && c.Matches(pat)
}

// Validate rejects an exclusion that would match everything, or has fields that
// its type does not have.
func (e Exclusion) Validate() error {
	switch e.Type {
	case TypeAlert:
		if len(e.Signatures) > 0 {
			return fmt.Errorf("signatures need an exclusion of type %q", TypeSignature)
		}
	case TypeSignature:
		if len(e.Rules) > 0 {
			return fmt.Errorf("an exclusion of type %q has signatures, not rules", e.Type)
		}
		if len(e.Signatures) == 0 {
			return fmt.Errorf("an exclusion of type %q must name at least one signature", e.Type)
		}
		if e.empty() && slices.ContainsFunc(e.Signatures, func(s string) bool { return strings.Trim(s, "*") == "" }) {
			return fmt.Errorf("an exclusion of all signatures must also name a program, user or container")
		}
		return nil
	case TypeMemory:
		if len(e.Rules) > 0 || len(e.Signatures) > 0 {
			return fmt.Errorf("an exclusion of type %q names programs, not rules or signatures: their memory is not scanned at all", e.Type)
		}
	default:
		return fmt.Errorf("unknown type %q of exclusion: use %q, %q, or none for alerts", e.Type, TypeSignature, TypeMemory)
	}
	if e.empty() {
		return fmt.Errorf("exclusion must set at least one of rules/comm/exe/cmdline/uid/parent, or name a container")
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
	add("signatures", e.Signatures)
	add("rules", e.Rules)
	add("comm", e.Comm)
	add("exe", e.Exe)
	add("cmdline", e.Cmdline)
	add("parent", e.Parent)
	add("container", e.Container)
	if len(parts) == 0 {
		return "exclusion"
	}
	return strings.Join(parts, " ")
}

// Subject is what exclusions are matched against.
type Subject struct {
	Rule, Comm, Exe, Cmdline string
	Signature                string // the YARA rule or ClamAV signature that matched, if any
	UID                      uint32
	ParentComm, ParentExe    string // "" if unknown
	// Deleted and ParentDeleted say that the file at the path is gone.
	Deleted, ParentDeleted bool
	Container              *event.Containment // nil on the host
}

// deletedMark was part of the path in alerts before, and so may be in exclusions
// made from them. These go on to cover only programs whose file is gone.
const deletedMark = " (deleted)"

// matches reports whether the alert fields satisfy every set criterion.
func (e Exclusion) matches(a Subject) bool {
	if e.Validate() != nil {
		return false
	}
	switch e.Type {
	case TypeSignature:
		if a.Signature == "" || !anyGlobFold(e.Signatures, a.Signature) {
			return false
		}
	case TypeMemory:
		if rule, _, _ := strings.Cut(a.Rule, ":"); rule != memoryRule {
			return false
		}
	}
	if len(e.Container) > 0 {
		if a.Container == nil || !slices.ContainsFunc(e.Container, func(pat string) bool { return fitsContainer(pat, a.Container) }) {
			return false
		}
	} else if a.Container != nil && (len(e.Exe) > 0 || slices.ContainsFunc(e.Parent, isPath)) {
		return false
	}
	if len(e.Rules) > 0 && !anyGlobFold(e.Rules, a.Rule) {
		return false
	}
	if len(e.Comm) > 0 && !anyGlob(e.Comm, a.Comm) {
		return false
	}
	if len(e.Exe) > 0 && !anyGlob(e.Exe, a.Exe) && !(a.Deleted && anyGlob(e.Exe, a.Exe+deletedMark)) {
		return false
	}
	if len(e.Cmdline) > 0 && !anySubstr(e.Cmdline, a.Cmdline) {
		return false
	}
	if len(e.UID) > 0 && !anyU32(e.UID, a.UID) {
		return false
	}
	if len(e.Parent) > 0 && !slices.ContainsFunc(e.Parent, a.hasParent) {
		return false
	}
	return true
}

func isPath(pat string) bool { return strings.Contains(pat, "/") }

// hasParent reports whether the parent fits pat. An unknown one never does.
func (a Subject) hasParent(pat string) bool {
	if isPath(pat) {
		return a.ParentExe != "" && (event.Glob(pat, a.ParentExe) || a.ParentDeleted && event.Glob(pat, a.ParentExe+deletedMark))
	}
	// The kernel's name is cut after 15 characters, and threads change it.
	return a.ParentComm != "" && event.Glob(pat, a.ParentComm) ||
		a.ParentExe != "" && event.Glob(pat, filepath.Base(a.ParentExe))
}

// Set is an immutable collection of exclusions, safe to share by pointer.
type Set struct {
	items []Exclusion
}

// NewSet builds a set, dropping entries that are not valid, such as those that
// match everything.
func NewSet(items []Exclusion) *Set {
	s := &Set{}
	for _, e := range items {
		if err := e.Validate(); err != nil {
			slog.Warn("exclusion ignored", "exclusion", e.label(), "err", err)
			continue
		}
		s.items = append(s.items, e)
	}
	return s
}

// Match returns whether the alert is excluded and, if so, a reason. Nil-safe.
func (s *Set) Match(a Subject) (bool, string) {
	if s == nil {
		return false, ""
	}
	for _, e := range s.items {
		if e.matches(a) {
			return true, e.label()
		}
	}
	return false, ""
}

// SkipMemory reports whether the memory of a program is not to be scanned.
// Nil-safe.
func (s *Set) SkipMemory(a Subject) bool {
	if s == nil {
		return false
	}
	a.Rule = memoryRule
	return slices.ContainsFunc(s.items, func(e Exclusion) bool { return e.Type == TypeMemory && e.matches(a) })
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
		if event.Glob(p, s) {
			return true
		}
	}
	return false
}

func anyGlobFold(pats []string, s string) bool {
	s = strings.ToUpper(s)
	for _, p := range pats {
		if event.Glob(strings.ToUpper(p), s) {
			return true
		}
	}
	return false
}
