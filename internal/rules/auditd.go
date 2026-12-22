package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/perch/perch/internal/event"
)

// Translation of Sigma rules for auditd.
//
// Auditd describes an action with several records and one rule may list
// alternatives over different records. Each group of a selection is compiled
// once per perch event that carries the information of its record, and is
// tied to that event. A SYSCALL record also accompanies every execve, so it
// maps to exec events as well as to syscall events.

// auditView is a perch event seen as an auditd record.
type auditView struct {
	event   string
	fields  map[string]string
	keyword string // field that bare keywords search
}

var (
	auditExec = &auditView{"exec", withProcFields(map[string]string{
		"a0": "argv0", "a1": "argv1", "a2": "argv2", "a3": "argv3", "a4": "argv4",
		"a5": "argv5", "a6": "argv6", "a7": "argv7", "a8": "argv8", "a9": "argv9"}), "cmdline"}
	auditFile = &auditView{"file", withProcFields(map[string]string{
		"name": "paths", "nametype": "nametype"}), "path"}
	auditSyscall = &auditView{"syscall", withProcFields(map[string]string{
		"SYSCALL": "syscall", "a0": "arg0_hex", "a1": "arg1_hex", "a2": "arg2_hex", "a3": "arg3_hex"}), "str"}
	// The SYSCALL record of an execve. Its a0-a3 are pointers, not argv.
	auditExecSyscall = &auditView{"exec", withProcFields(map[string]string{"SYSCALL": "syscall"}), "cmdline"}
	auditConnect     = &auditView{"net", withProcFields(nil), "cmdline"}
)

func withProcFields(m map[string]string) map[string]string {
	out := map[string]string{"exe": "exe", "comm": "comm", "uid": "uid", "euid": "euid", "pid": "pid", "ppid": "ppid"}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// auditKeys translates the keys of the widely used audit.rules from
// github.com/Neo23x0/auditd that stand for one observable action. Any other
// key is local configuration and has no meaning here.
var auditKeys = map[string]string{ // key -> address family of the connect
	"network_connect_4": "ipv4",
	"network_connect_6": "ipv6",
}

type auditCompiler struct {
	*sigmaCompiler
	views      []*auditView // of all typed groups, for groups without a type
	unobserved []string     // record types perch has no event for
}

// auditGroups returns the mappings of every selection.
func auditGroups(d *yaml.Node) []*yaml.Node {
	var out []*yaml.Node
	for i := 0; i+1 < len(d.Content); i += 2 {
		switch v := d.Content[i+1]; v.Kind {
		case yaml.MappingNode:
			out = append(out, v)
		case yaml.SequenceNode:
			for _, x := range v.Content {
				if x.Kind == yaml.MappingNode {
					out = append(out, x)
				}
			}
		}
	}
	return out
}

func newAuditCompiler(c *sigmaCompiler, d *yaml.Node) (*auditCompiler, error) {
	a := &auditCompiler{sigmaCompiler: c}
	pathGroups, changing := 0, 0
	for _, g := range auditGroups(d) {
		views, typed, err := a.groupViews(g)
		if err != nil {
			return nil, err
		}
		if !typed {
			continue
		}
		for _, v := range views {
			if !slices.Contains(a.views, v) {
				a.views = append(a.views, v)
			}
		}
		if slices.Contains(views, auditFile) {
			pathGroups++
			if vals := scalars(mapGet(g, "nametype")); len(vals) > 0 &&
				!slices.ContainsFunc(vals, func(s string) bool { return s != "CREATE" && s != "DELETE" }) {
				changing++
			}
		}
	}
	if len(a.views) == 0 && len(a.unobserved) == 0 && usesArgv(d) {
		a.views = []*auditView{auditExec}
	}
	if len(a.views) == 0 {
		if len(a.unobserved) > 0 {
			return nil, scopeErrorf("auditd record type %s is not observable", strings.Join(a.unobserved, ", "))
		}
		return nil, errors.New("auditd rule without a record type")
	}
	c.paths = pathAny
	if pathGroups > 0 && pathGroups == changing {
		c.paths = pathWrite // reads can never match
	}
	return a, nil
}

// usesArgv reports whether a rule can only be about EXECVE records although it
// does not say so: no other record has an argument past a3.
func usesArgv(d *yaml.Node) bool {
	for _, g := range auditGroups(d) {
		for i := 0; i+1 < len(g.Content); i += 2 {
			name, _, _ := strings.Cut(g.Content[i].Value, "|")
			if len(name) == 2 && name[0] == 'a' && name[1] >= '4' && name[1] <= '9' {
				return true
			}
		}
	}
	return false
}

// groupViews returns the events a group can match. typed is false when the
// group does not name a record type.
func (a *auditCompiler) groupViews(g *yaml.Node) (views []*auditView, typed bool, err error) {
	types := scalars(mapGet(g, "type"))
	for _, t := range types {
		switch strings.ToUpper(t) {
		case "EXECVE":
			views = append(views, auditExec)
		case "PATH":
			views = append(views, auditFile)
		case "SYSCALL":
			if mapGet(g, "key") != nil {
				views = append(views, auditConnect)
				continue
			}
			execs, others := splitExec(scalars(mapGet(g, "SYSCALL")))
			switch {
			case len(execs) == 0 && len(others) == 0: // any syscall
				views = append(views, auditExecSyscall, auditSyscall)
			case len(execs) > 0 && !slices.Contains(execs, "execve"):
				return nil, true, errors.New("execveat cannot be told apart from execve")
			default:
				if len(execs) > 0 {
					views = append(views, auditExecSyscall)
				}
				if len(others) > 0 {
					views = append(views, auditSyscall)
				}
			}
		default:
			if !slices.Contains(a.unobserved, t) {
				a.unobserved = append(a.unobserved, t)
			}
		}
	}
	return views, len(types) > 0, nil
}

func splitExec(names []string) (execs, others []string) {
	for _, n := range names {
		if n == "execve" || n == "execveat" {
			execs = append(execs, n)
		} else {
			others = append(others, n)
		}
	}
	return execs, others
}

func (a *auditCompiler) selection(n *yaml.Node) (selection, error) {
	switch n.Kind {
	case yaml.MappingNode:
		return a.group(n)
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			return nil, errors.New("empty selection")
		}
		var sel selection
		if n.Content[0].Kind == yaml.ScalarNode { // keyword search
			for _, v := range a.views {
				m, err := a.matcher(v.keyword, []string{"contains"}, n)
				if err != nil {
					return nil, err
				}
				sel = append(sel, []*fieldMatcher{eventIs(v.event), m})
			}
			return sel, nil
		}
		for _, item := range n.Content {
			if item.Kind != yaml.MappingNode {
				return nil, errors.New("mixed list in selection")
			}
			s, err := a.group(item)
			if err != nil {
				return nil, err
			}
			sel = append(sel, s...)
		}
		return sel, nil
	}
	return nil, errors.New("unsupported selection")
}

// group compiles one mapping into an alternative per event it can match. The
// result is empty, and never matches, if perch has no such event.
func (a *auditCompiler) group(n *yaml.Node) (selection, error) {
	if len(n.Content) == 0 {
		return nil, errors.New("empty selection")
	}
	views, typed, err := a.groupViews(n)
	if err != nil {
		return nil, err
	}
	if !typed {
		views = a.views
	}
	var sel selection
	var firstErr error
	for _, v := range views {
		g, err := a.groupFor(v, n)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sel = append(sel, g)
	}
	if len(sel) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return sel, nil
}

func (a *auditCompiler) groupFor(v *auditView, n *yaml.Node) ([]*fieldMatcher, error) {
	// Check the fields first: compiling a matcher requests kernel telemetry.
	for i := 0; i+1 < len(n.Content); i += 2 {
		name, _, _ := strings.Cut(n.Content[i].Value, "|")
		if _, ok := v.fields[name]; !ok && name != "" && name != "type" && !(name == "key" && v == auditConnect) {
			return nil, fmt.Errorf("field %q is not observable", name)
		}
	}
	g := []*fieldMatcher{eventIs(v.event)}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, val := n.Content[i], n.Content[i+1]
		parts := strings.Split(k.Value, "|")
		field := v.fields[parts[0]]
		switch parts[0] {
		case "type":
			continue
		case "":
			field = v.keyword
		case "key":
			m := &fieldMatcher{field: "family", op: "eq"}
			for _, key := range scalars(val) {
				fam, ok := auditKeys[key]
				if !ok || len(parts) > 1 {
					return nil, fmt.Errorf("audit rule key %q is local configuration", key)
				}
				m.values = append(m.values, value{str: fam})
			}
			g = append(g, m, &fieldMatcher{field: "dir", op: "eq", values: []value{{str: event.NetConnect.String()}}})
			continue
		case "SYSCALL":
			if len(parts) == 1 {
				execs, others := splitExec(scalars(val))
				names := others
				if v == auditExecSyscall {
					names = execs
				}
				val = &yaml.Node{Kind: yaml.SequenceNode}
				for _, s := range names {
					val.Content = append(val.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s})
				}
			}
		}
		m, err := a.matcher(field, parts[1:], val)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k.Value, err)
		}
		g = append(g, m)
	}
	return g, nil
}

func eventIs(kind string) *fieldMatcher {
	return &fieldMatcher{field: "event", op: "eq", values: []value{{str: kind}}}
}

// kinds returns the events that can satisfy c, given the compiled
// selections. Selections tied to different events cannot hold together.
func (a *auditCompiler) kinds(c cond, sels []selection) []string {
	var out []string
	for _, v := range a.views {
		if slices.Contains(out, v.event) {
			continue
		}
		if satisfiable(c, func(i int) bool {
			return slices.ContainsFunc(sels[i], func(g []*fieldMatcher) bool { return g[0].values[0].str == v.event })
		}) {
			out = append(out, v.event)
		}
	}
	return out
}

// satisfiable reports whether c can be true when only the selections in can
// are able to match.
func satisfiable(c cond, can func(int) bool) bool {
	switch c := c.(type) {
	case condRef:
		return can(int(c))
	case condAnd:
		return !slices.ContainsFunc(c, func(x cond) bool { return !satisfiable(x, can) })
	case condOr:
		return slices.ContainsFunc(c, func(x cond) bool { return satisfiable(x, can) })
	case condOf:
		return c.eval(can)
	}
	return true // a negation can always hold
}

func mapGet(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// scalars returns a scalar, or the scalars of a list, as strings.
func scalars(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		return []string{n.Value}
	}
	var out []string
	for _, x := range n.Content {
		out = append(out, x.Value)
	}
	return out
}
