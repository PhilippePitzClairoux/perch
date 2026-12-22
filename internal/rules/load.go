// Package rules loads detection rules written in YAML and compiles them
// into detect.Rule implementations.
//
// The format is deliberately close to Sigma: named selections of field
// matchers combined by a boolean condition. See RULES.md for the reference.
package rules

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Spec is the on-disk form of a rule.
type Spec struct {
	ID          string         `yaml:"id"`
	Name        string         `yaml:"name"`
	Description string         `yaml:"description"`
	Severity    string         `yaml:"severity"`
	MITRE       []string       `yaml:"mitre"`
	Enabled     *bool          `yaml:"enabled"`
	Event       string         `yaml:"event"`
	Detection   yaml.Node      `yaml:"detection"`
	Message     string         `yaml:"message"`
	DedupKey    string         `yaml:"dedup_key"`
	Threshold   *ThresholdSpec `yaml:"threshold"`
	// Telemetry this rule needs from the kernel.
	Syscalls []string   `yaml:"syscalls"`
	Paths    []PathSpec `yaml:"paths"`
}

// ThresholdSpec turns a rule into an aggregation: it fires when the
// condition matched Count times (or Count distinct values of Distinct)
// within Window, per GroupBy key.
type ThresholdSpec struct {
	Count    int      `yaml:"count"`
	Window   string   `yaml:"window"`
	GroupBy  []string `yaml:"group_by"`
	Distinct string   `yaml:"distinct"`
}

// PathSpec asks the kernel to report opens under Prefix.
type PathSpec struct {
	Prefix    string `yaml:"prefix"`
	WriteOnly bool   `yaml:"write_only"`
}

// Set is the result of loading rule files.
type Set struct {
	Rules []*Rule
	// Union of the telemetry requirements of all enabled rules.
	Syscalls []string
	Paths    []PathSpec
	// Skipped lists rules that were not loaded (Sigma rules using fields
	// or log sources perch cannot observe, deprecated rules, ...).
	Skipped []Skip
}

// ExpandPaths resolves glob patterns (e.g. /home/*/.bash_history) in path
// specs against the file system. Patterns matching nothing are dropped; a
// trailing "/" on the pattern is kept on every match.
func ExpandPaths(specs []PathSpec) []PathSpec {
	var out []PathSpec
	for _, p := range specs {
		if !strings.ContainsAny(p.Prefix, "*?[") {
			out = append(out, p)
			continue
		}
		matches, _ := filepath.Glob(strings.TrimSuffix(p.Prefix, "/"))
		for _, m := range matches {
			if strings.HasSuffix(p.Prefix, "/") {
				m += "/"
			}
			if len(m) < 256 {
				out = append(out, PathSpec{Prefix: m, WriteOnly: p.WriteOnly})
			}
		}
	}
	return out
}

// Skip is a rule that was not loaded, and why.
type Skip struct {
	File   string
	Title  string
	Reason string
	// ByDesign marks a rule that was never meant to run here: another
	// product, a log source perch does not collect, a retired rule or one
	// below the requested severity. Other skips are gaps in coverage.
	ByDesign bool
}

// outOfScope is a compile error that yields a ByDesign skip.
type outOfScope struct{ error }

func scopeErrorf(format string, args ...any) error {
	return outOfScope{fmt.Errorf(format, args...)}
}

func isOutOfScope(err error) bool {
	var o outOfScope
	return errors.As(err, &o)
}

// Merge adds the rules of o to s. Rule ids must stay unique.
func (s *Set) Merge(o *Set) error {
	ids := map[string]string{}
	for _, r := range s.Rules {
		ids[strings.ToUpper(r.meta.ID)] = r.File
	}
	var errs []error
	for _, r := range o.Rules {
		if prev, dup := ids[strings.ToUpper(r.meta.ID)]; dup {
			errs = append(errs, fmt.Errorf("%s: duplicate rule id %q (also in %s)", r.File, r.meta.ID, prev))
			continue
		}
		ids[strings.ToUpper(r.meta.ID)] = r.File
		s.Rules = append(s.Rules, r)
	}
	s.Skipped = append(s.Skipped, o.Skipped...)
	s.summarize()
	return errors.Join(errs...)
}

// summarize recomputes the telemetry union from the rules.
func (s *Set) summarize() {
	syscalls := map[string]bool{}
	paths := map[PathSpec]bool{}
	for _, r := range s.Rules {
		for _, sc := range r.syscalls {
			syscalls[sc] = true
		}
		for _, p := range r.paths {
			paths[p] = true
		}
	}
	s.Syscalls = slices.Sorted(maps.Keys(syscalls))
	s.Paths = s.Paths[:0]
	for p := range paths {
		s.Paths = append(s.Paths, p)
	}
	sort.Slice(s.Paths, func(i, j int) bool {
		if s.Paths[i].Prefix != s.Paths[j].Prefix {
			return s.Paths[i].Prefix < s.Paths[j].Prefix
		}
		return !s.Paths[i].WriteOnly
	})
}

// ruleFiles expands files and directories (recursively, *.yml/*.yaml).
func ruleFiles(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ext := strings.ToLower(filepath.Ext(path))
			if !d.IsDir() && (ext == ".yml" || ext == ".yaml") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

// Load reads rules from files and directories (recursively, *.yml/*.yaml).
// Files may contain several rules separated by "---". Any invalid rule
// fails the whole load, with every problem reported.
func Load(paths []string) (*Set, error) {
	files, err := ruleFiles(paths)
	if err != nil {
		return nil, err
	}
	set := &Set{}
	var errs []error
	ids := map[string]string{}
	for _, f := range files {
		specs, err := readFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for i, s := range specs {
			where := fmt.Sprintf("%s (rule #%d", f, i+1)
			if s.ID != "" {
				where += " " + s.ID
			}
			where += ")"
			if s.Enabled != nil && !*s.Enabled {
				continue
			}
			r, err := Compile(s)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
				continue
			}
			key := strings.ToUpper(r.meta.ID)
			if prev, dup := ids[key]; dup {
				errs = append(errs, fmt.Errorf("%s: duplicate rule id %q (also in %s)", where, r.meta.ID, prev))
				continue
			}
			ids[key] = f
			r.File = f
			set.Rules = append(set.Rules, r)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	set.summarize()
	return set, nil
}

func readFile(path string) ([]Spec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true) // typos in keys are errors, not silently ignored
	var out []Spec
	for {
		var s Spec
		err := dec.Decode(&s)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if s.ID == "" && s.Event == "" && s.Detection.Kind == 0 {
			continue // empty document, e.g. a trailing "---"
		}
		out = append(out, s)
	}
	return out, nil
}
