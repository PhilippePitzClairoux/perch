package suggest

import (
	"path"
	"slices"
	"strings"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/exclude"
)

// Alert is what Common needs to know about an alert.
type Alert struct {
	Rule       string             `json:"rule"`
	Comm       string             `json:"comm"`
	Exe        string             `json:"exe"`
	Cmdline    string             `json:"cmdline"`
	UID        uint32             `json:"uid"`
	ParentComm string             `json:"parent_comm"`
	ParentExe  string             `json:"parent_exe"`
	Container  *event.Containment `json:"container"`
	// Parents and Containers are the values for an exclusion that would select
	// the parent and the container, the best one first.
	Parents    []string `json:"parents"`
	Containers []string `json:"containers"`
}

// CommonExclusion covers several alerts.
type CommonExclusion struct {
	exclude.Exclusion
	Differ []string `json:"differ"` // fields left open because the alerts differ
	Missed int      `json:"missed"` // alerts it does not cover after all
}

// maxListed is how many different values are worth listing in a field.
const maxListed = 10

// Common returns the narrowest sensible exclusion for all of the alerts: all of
// their rules, and what the alerts have in common. Where nothing is common, the
// values are listed if the exclusion would otherwise say little about the
// program.
func Common(alerts []Alert) CommonExclusion {
	var c CommonExclusion
	if len(alerts) == 0 {
		return c
	}
	open := func(field string) { c.Differ = append(c.Differ, field) }
	// Paths select nothing in a container unless the exclusion names it, which
	// it cannot if some alerts are from the host or from one it cannot name.
	inside := 0
	for _, a := range alerts {
		if a.Container != nil {
			inside++
		}
	}
	containers := distinct(alerts, func(a Alert) string { return first(a.Containers) })
	named := inside == len(alerts) && !slices.Contains(containers, "")
	paths := named || inside == 0
	switch shared := sharedValues(alerts, func(a Alert) []string { return a.Containers }); {
	case !named:
		if inside > 0 {
			open("container")
		}
	case len(shared) > 0:
		c.Container = shared[:1]
	case len(containers) <= maxListed:
		c.Container = containers
	default:
		open("container")
		paths = false
	}

	c.Rules = distinct(alerts, func(a Alert) string { return a.Rule })
	comms := distinct(alerts, func(a Alert) string { return pattern(a.Comm) })
	if len(comms) == 1 && comms[0] != "" {
		c.Comm = comms
	}
	exes := distinct(alerts, func(a Alert) string { return pattern(a.Exe) })
	known := !slices.Contains(exes, "")
	switch dir := commonDir(exes); {
	case !known || !paths:
	case len(exes) == 1:
		c.Exe = exes
	case strings.HasPrefix(dir, "/") && !strings.Contains(dir, "*") && !broadDir(dir):
		c.Exe = []string{dir + "/*"}
	case len(c.Comm) == 0 && len(exes) <= maxListed:
		c.Exe = exes
	}
	if len(c.Comm) == 0 && len(c.Exe) == 0 && len(comms) <= maxListed && !slices.Contains(comms, "") {
		c.Comm = comms
	}
	if len(c.Exe) == 0 && len(exes) > 1 {
		open("exe")
	}
	if len(c.Comm) == 0 && len(comms) > 1 {
		open("comm")
	}

	line := alerts[0].Cmdline
	for _, a := range alerts[1:] {
		line = sharedArgs(line, a.Cmdline)
	}
	// Commas separate the values in the form.
	line = slices.MaxFunc(strings.Split(line, ","), func(a, b string) int { return len(strings.TrimSpace(a)) - len(strings.TrimSpace(b)) })
	line = strings.TrimSpace(line)
	if len(line) >= 4 && line != alerts[0].Exe && line != path.Base(alerts[0].Exe) && line != alerts[0].Comm {
		c.Cmdline = []string{line}
	} else if len(distinct(alerts, func(a Alert) string { return a.Cmdline })) > 1 {
		open("cmdline")
	}

	for _, a := range alerts {
		if !slices.Contains(c.UID, a.UID) {
			c.UID = append(c.UID, a.UID)
		}
	}
	if len(c.UID) > maxListed {
		c.UID = nil
		open("uid")
	}

	parents := sharedValues(alerts, func(a Alert) []string { return a.Parents })
	if !paths {
		parents = slices.DeleteFunc(parents, func(v string) bool { return strings.Contains(v, "/") })
	}
	if len(parents) > 0 {
		c.Parent = []string{pattern(parents[0])}
	} else if len(distinct(alerts, func(a Alert) string { return first(a.Parents) })) > 1 || inside > 0 && !paths {
		open("parent")
	}

	set := exclude.NewSet([]exclude.Exclusion{c.Exclusion})
	for _, a := range alerts {
		ok, _ := set.Match(exclude.Subject{Rule: a.Rule, Comm: a.Comm, Exe: a.Exe, Cmdline: a.Cmdline, UID: a.UID,
			ParentComm: a.ParentComm, ParentExe: a.ParentExe, Container: a.Container})
		if !ok {
			c.Missed++
		}
	}
	return c
}

// pattern makes a value fit for the form, in which commas separate values.
func pattern(v string) string { return strings.ReplaceAll(v, ",", "*") }

func first(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

func distinct(alerts []Alert, value func(Alert) string) []string {
	var out []string
	for _, a := range alerts {
		if v := value(a); !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// sharedValues returns the values that every alert has, in the order of the
// first alert.
func sharedValues(alerts []Alert, values func(Alert) []string) []string {
	var out []string
	for _, v := range values(alerts[0]) {
		if v != "" && !slices.ContainsFunc(alerts, func(a Alert) bool { return !slices.Contains(values(a), v) }) {
			out = append(out, v)
		}
	}
	return out
}

// sharedArgs returns the longest run of whole arguments that is in both
// command lines.
func sharedArgs(a, b string) string {
	if a == b {
		return a
	}
	as, bs := strings.Split(a, " "), strings.Split(b, " ")
	best := ""
	run := make([]int, len(bs)+1) // of equal arguments that end here
	for i := range as {
		for j := len(bs); j > 0; j-- {
			if as[i] != bs[j-1] {
				run[j] = 0
				continue
			}
			run[j] = run[j-1] + 1
			if s := strings.Join(as[i+1-run[j]:i+1], " "); len(s) > len(best) {
				best = s
			}
		}
	}
	return best
}
