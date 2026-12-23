// Package investigate tells what to look at when an alert fires.
package investigate

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"sync"
)

//go:embed steps*.txt
var files embed.FS

var guides = sync.OnceValue(func() map[string][]string {
	g, err := load()
	if err != nil {
		panic(err) // the tests load the same files
	}
	return g
})

func load() (map[string][]string, error) {
	names, err := fs.Glob(files, "steps*.txt")
	if err != nil {
		return nil, err
	}
	macros, out := map[string]string{}, map[string][]string{}
	var keys []string
	for _, name := range names { // in order, so that the first defines the macros
		b, err := files.ReadFile(name)
		if err != nil {
			return nil, err
		}
		for i, line := range strings.Split(string(b), "\n") {
			fail := func(what string) error { return fmt.Errorf("%s:%d: %s: %s", name, i+1, what, line) }
			line = strings.TrimSpace(line)
			def, text, isDef := strings.Cut(line, " = ")
			switch {
			case line == "" || line[0] == '#':
			case line[0] == '@' && isDef:
				macros[def] = text
			case line[0] == '@' || strings.HasPrefix(line, "- "):
				step, ok := strings.CutPrefix(line, "- ")
				if !ok {
					if step = macros[line]; step == "" {
						return nil, fail("unknown macro")
					}
				}
				if len(keys) == 0 {
					return nil, fail("step without a key")
				}
				for _, k := range keys {
					out[k] = append(out[k], step)
				}
			case strings.HasSuffix(line, ":"):
				keys = strings.Fields(strings.TrimSuffix(line, ":"))
				for _, k := range keys {
					if out[k] != nil {
						return nil, fail("second entry for " + k)
					}
				}
			default:
				return nil, fail("neither a key nor a step")
			}
		}
	}
	return out, nil
}

var sigmaKey = regexp.MustCompile(`^SIGMA-[0-9a-f]{8}`)

// ForRule returns the steps written for a rule itself, nil if there are none.
func ForRule(id string) []string {
	id, _, _ = strings.Cut(id, ":") // YARA_MATCH:<rule>
	if k := sigmaKey.FindString(id); k != "" {
		id = k
	}
	return guides()[id]
}

// Steps returns the steps for an alert: those of its rule, or else of the first
// of its techniques or tactics that has some. In them, `search ...` is a query
// for the Timeline and {name} a value of the alert.
func Steps(id string, techniques, tactics []string) []string {
	if s := ForRule(id); s != nil {
		return s
	}
	for _, t := range techniques {
		if s := guides()[t]; s != nil {
			return s
		}
	}
	for _, t := range techniques {
		parent, _, _ := strings.Cut(t, ".")
		if s := guides()[parent]; s != nil {
			return s
		}
	}
	for _, t := range tactics {
		if s := guides()[t]; s != nil {
			return s
		}
	}
	return guides()["execution"]
}

// Keys returns what there are steps for.
func Keys() []string {
	var out []string
	for k := range guides() {
		out = append(out, k)
	}
	return out
}
