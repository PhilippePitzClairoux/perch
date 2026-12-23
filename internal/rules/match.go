package rules

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Modifiers that can follow a field name: "field|op|flag|flag".
var ops = map[string]bool{
	"eq": true, "contains": true, "startswith": true, "endswith": true, "re": true,
	"cidr": true, "gt": true, "gte": true, "lt": true, "lte": true, "exists": true,
	"anybits": true, "allbits": true,
}

// fieldMatcher is one "field|mods: values" entry of a selection.
type fieldMatcher struct {
	field  string
	op     string
	all    bool // every value must match (default: any)
	nocase bool
	values []value
}

type value struct {
	null  bool
	str   string
	num   int64
	isNum bool
	b     bool
	isB   bool
	re    *regexp.Regexp
	pfx   netip.Prefix
	// glob, when set, replaces the string comparison of eq/contains/
	// startswith/endswith (Sigma values with * and ? wildcards).
	glob *regexp.Regexp
}

// selection is an OR of AND-groups: a mapping is one group, a list of
// mappings is several.
type selection [][]*fieldMatcher

func (s selection) match(r *resolver) bool {
	for _, group := range s {
		ok := true
		for _, m := range group {
			if !m.match(r) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func compileSelection(kind string, n *yaml.Node) (selection, error) {
	switch n.Kind {
	case yaml.MappingNode:
		g, err := compileGroup(kind, n)
		if err != nil {
			return nil, err
		}
		return selection{g}, nil
	case yaml.SequenceNode:
		var sel selection
		for _, item := range n.Content {
			if item.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("line %d: list items of a selection must be mappings", item.Line)
			}
			g, err := compileGroup(kind, item)
			if err != nil {
				return nil, err
			}
			sel = append(sel, g)
		}
		if len(sel) == 0 {
			return nil, fmt.Errorf("line %d: empty selection", n.Line)
		}
		return sel, nil
	}
	return nil, fmt.Errorf("line %d: a selection must be a mapping or a list of mappings", n.Line)
}

func compileGroup(kind string, n *yaml.Node) ([]*fieldMatcher, error) {
	var g []*fieldMatcher
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		m, err := compileMatcher(kind, k.Value, v)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", k.Line, err)
		}
		g = append(g, m)
	}
	if len(g) == 0 {
		return nil, fmt.Errorf("line %d: empty selection", n.Line)
	}
	// The order makes no difference to the result, so start with what is
	// quick to compare.
	slices.SortStableFunc(g, func(a, b *fieldMatcher) int { return a.cost() - b.cost() })
	return g, nil
}

// cost is a rough measure of how long the comparison takes.
func (m *fieldMatcher) cost() int {
	long := strings.Contains(m.field, "cmdline") || strings.HasPrefix(m.field, "ancestors.") || strings.HasSuffix(m.field, "args")
	switch re := m.op == "re"; {
	case long && re:
		return 3
	case long:
		return 2
	case re:
		return 1
	}
	return 0
}

// cost is that of the comparisons that are always made.
func (s selection) cost() (n int) {
	for _, g := range s {
		n = max(n, g[0].cost())
	}
	return n
}

func compileMatcher(kind, key string, vn *yaml.Node) (*fieldMatcher, error) {
	parts := strings.Split(key, "|")
	m := &fieldMatcher{field: parts[0], op: "eq"}
	if !validField(kind, m.field) {
		return nil, fmt.Errorf("unknown field %q for event %q (valid: %s)", m.field, kind, strings.Join(FieldsFor(kind), ", "))
	}
	opSet := false
	for _, mod := range parts[1:] {
		switch {
		case mod == "all":
			m.all = true
		case mod == "i" || mod == "nocase":
			m.nocase = true
		case ops[mod]:
			if opSet {
				return nil, fmt.Errorf("%q: only one operator allowed", key)
			}
			m.op, opSet = mod, true
		default:
			return nil, fmt.Errorf("%q: unknown modifier %q", key, mod)
		}
	}

	var raws []*yaml.Node
	switch vn.Kind {
	case yaml.ScalarNode:
		raws = []*yaml.Node{vn}
	case yaml.SequenceNode:
		raws = vn.Content
		if len(raws) == 0 {
			return nil, fmt.Errorf("%q: empty value list", key)
		}
	default:
		return nil, fmt.Errorf("%q: value must be a scalar or a list of scalars", key)
	}
	for _, rn := range raws {
		if rn.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%q: value must be a scalar or a list of scalars", key)
		}
		v, err := compileValue(m, rn)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", key, err)
		}
		m.values = append(m.values, v)
	}
	return m, nil
}

func compileValue(m *fieldMatcher, n *yaml.Node) (value, error) {
	var v value
	if n.Tag == "!!null" {
		if m.op != "eq" {
			return v, fmt.Errorf("null is only valid with plain equality")
		}
		v.null = true
		return v, nil
	}
	v.str = n.Value
	if i, err := strconv.ParseInt(n.Value, 0, 64); err == nil {
		v.num, v.isNum = i, true
	}
	if n.Tag == "!!bool" {
		v.b, v.isB = n.Value == "true", true
	}
	switch m.op {
	case "re":
		expr := v.str
		if m.nocase {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return v, err
		}
		v.re = re
	case "cidr":
		p, err := netip.ParsePrefix(v.str)
		if err != nil {
			a, err2 := netip.ParseAddr(v.str)
			if err2 != nil {
				return v, err
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		v.pfx = p.Masked()
	case "gt", "gte", "lt", "lte", "anybits", "allbits":
		if !v.isNum {
			return v, fmt.Errorf("%s needs a number, got %q", m.op, v.str)
		}
	case "exists":
		if !v.isB {
			return v, fmt.Errorf("exists needs true or false")
		}
	}
	if m.nocase {
		v.str = strings.ToLower(v.str)
	}
	return v, nil
}

func (m *fieldMatcher) match(r *resolver) bool {
	actual, ok := r.get(m.field)
	if m.op == "exists" {
		present := ok && !isEmpty(actual)
		return present == m.values[0].b
	}
	if !ok {
		for _, v := range m.values {
			if v.null {
				return true
			}
		}
		return false
	}
	elems, isList := actual.([]string)
	matchV := func(v value) bool {
		if !isList {
			return m.matchOne(actual, v)
		}
		for _, e := range elems {
			if m.matchOne(e, v) {
				return true
			}
		}
		return false
	}
	if m.all {
		for _, v := range m.values {
			if !matchV(v) {
				return false
			}
		}
		return true
	}
	for _, v := range m.values {
		if matchV(v) {
			return true
		}
	}
	return false
}

func (m *fieldMatcher) matchOne(actual any, v value) bool {
	if v.null {
		return isEmpty(actual)
	}
	switch m.op {
	case "gt", "gte", "lt", "lte":
		n, ok := toInt(actual)
		if !ok {
			return false
		}
		switch m.op {
		case "gt":
			return n > v.num
		case "gte":
			return n >= v.num
		case "lt":
			return n < v.num
		default:
			return n <= v.num
		}
	case "anybits", "allbits":
		n, ok := toInt(actual)
		if !ok {
			return false
		}
		if m.op == "anybits" {
			return n&v.num != 0
		}
		return n&v.num == v.num
	case "cidr":
		var a netip.Addr
		switch x := actual.(type) {
		case netip.Addr:
			a = x
		case string:
			var err error
			if a, err = netip.ParseAddr(x); err != nil {
				return false
			}
		default:
			return false
		}
		return v.pfx.Contains(a.Unmap())
	case "re":
		return v.re.MatchString(toString(actual))
	}

	if v.glob != nil {
		return v.glob.MatchString(toString(actual))
	}
	// eq / string ops
	if m.op == "eq" {
		switch x := actual.(type) {
		case int64:
			return v.isNum && x == v.num
		case bool:
			return v.isB && x == v.b
		}
	}
	s := toString(actual)
	if m.nocase {
		s = strings.ToLower(s)
	}
	switch m.op {
	case "eq":
		return s == v.str
	case "contains":
		return strings.Contains(s, v.str)
	case "startswith":
		return strings.HasPrefix(s, v.str)
	case "endswith":
		return strings.HasSuffix(s, v.str)
	}
	return false
}

func toInt(a any) (int64, bool) {
	switch x := a.(type) {
	case int64:
		return x, true
	case string:
		n, err := strconv.ParseInt(x, 0, 64)
		return n, err == nil
	}
	return 0, false
}

func toString(a any) string {
	switch x := a.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	case netip.Addr:
		return x.String()
	case []string:
		return strings.Join(x, " ")
	case nil:
		return ""
	}
	return fmt.Sprint(a)
}

func isEmpty(a any) bool {
	switch x := a.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []string:
		return len(x) == 0
	case netip.Addr:
		return !x.IsValid()
	}
	return false
}
