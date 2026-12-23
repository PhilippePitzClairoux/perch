package rules

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// Condition grammar (Sigma-like):
//
//	expr    := or
//	or      := and ( "or" and )*
//	and     := unary ( "and" unary )*
//	unary   := "not" unary | primary
//	primary := "(" expr ")" | quant "of" target | IDENT
//	quant   := "1" | "any" | "all"
//	target  := "them" | GLOB            e.g. selection_*
//
// IDENT/GLOB name selections in the detection block. The parsed condition
// refers to selections by their index in the names passed to parseCondition.

type cond interface {
	eval(sel func(i int) bool) bool
}

type condRef int
type condNot struct{ x cond }
type condAnd []cond
type condOr []cond
type condOf struct {
	all bool
	idx []int
}

func (c condRef) eval(s func(int) bool) bool { return s(int(c)) }
func (c condNot) eval(s func(int) bool) bool { return !c.x.eval(s) }
func (c condAnd) eval(s func(int) bool) bool {
	for _, x := range c {
		if !x.eval(s) {
			return false
		}
	}
	return true
}
func (c condOr) eval(s func(int) bool) bool {
	for _, x := range c {
		if x.eval(s) {
			return true
		}
	}
	return false
}
func (c condOf) eval(s func(int) bool) bool {
	for _, i := range c.idx {
		if s(i) != c.all {
			return !c.all
		}
	}
	return c.all
}

type condParser struct {
	toks   []string
	pos    int
	names  []string // selection names, in declaration order
	sorted []int    // indices into names, sorted by name
}

func parseCondition(src string, names []string) (cond, error) {
	toks, err := tokenize(src)
	if err != nil {
		return nil, err
	}
	sorted := make([]int, len(names))
	for i := range sorted {
		sorted[i] = i
	}
	sort.Slice(sorted, func(a, b int) bool { return names[sorted[a]] < names[sorted[b]] })
	p := &condParser{toks: toks, names: names, sorted: sorted}
	c, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in condition", p.toks[p.pos])
	}
	return c, nil
}

func tokenize(s string) ([]string, error) {
	var out []string
	for i := 0; i < len(s); {
		c := rune(s[i])
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '(' || c == ')':
			out = append(out, string(c))
			i++
		case c == '_' || c == '*' || c == '.' || c == '-' || unicode.IsLetter(c) || unicode.IsDigit(c):
			j := i
			for j < len(s) {
				d := rune(s[j])
				if d == '_' || d == '*' || d == '.' || d == '-' || unicode.IsLetter(d) || unicode.IsDigit(d) {
					j++
				} else {
					break
				}
			}
			out = append(out, s[i:j])
			i = j
		default:
			return nil, fmt.Errorf("unexpected character %q in condition", c)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty condition")
	}
	return out, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return strings.ToLower(p.toks[p.pos])
	}
	return ""
}

func (p *condParser) or() (cond, error) {
	x, err := p.and()
	if err != nil {
		return nil, err
	}
	terms := condOr{x}
	for p.peek() == "or" {
		p.pos++
		y, err := p.and()
		if err != nil {
			return nil, err
		}
		terms = append(terms, y)
	}
	if len(terms) == 1 {
		return x, nil
	}
	return terms, nil
}

func (p *condParser) and() (cond, error) {
	x, err := p.unary()
	if err != nil {
		return nil, err
	}
	terms := condAnd{x}
	for p.peek() == "and" {
		p.pos++
		y, err := p.unary()
		if err != nil {
			return nil, err
		}
		terms = append(terms, y)
	}
	if len(terms) == 1 {
		return x, nil
	}
	return terms, nil
}

func (p *condParser) unary() (cond, error) {
	if p.peek() == "not" {
		p.pos++
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		return condNot{x}, nil
	}
	return p.primary()
}

func (p *condParser) primary() (cond, error) {
	t := p.peek()
	switch t {
	case "":
		return nil, fmt.Errorf("condition ends unexpectedly")
	case "(":
		p.pos++
		x, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing ')' in condition")
		}
		p.pos++
		return x, nil
	case ")", "and", "or", "of":
		return nil, fmt.Errorf("unexpected %q in condition", t)
	}

	if (t == "1" || t == "any" || t == "all") && p.pos+1 < len(p.toks) && strings.ToLower(p.toks[p.pos+1]) == "of" {
		p.pos += 2
		target := p.peek()
		if target == "" {
			return nil, fmt.Errorf("missing target after 'of'")
		}
		p.pos++
		var idx []int
		for _, i := range p.sorted {
			if ok, _ := path.Match(target, p.names[i]); ok || target == "them" {
				idx = append(idx, i)
			}
		}
		if len(idx) == 0 {
			return nil, fmt.Errorf("%q matches no selection", target)
		}
		return condOf{all: t == "all", idx: idx}, nil
	}

	name := p.toks[p.pos]
	p.pos++
	for i, n := range p.names {
		if n == name {
			return condRef(i), nil
		}
	}
	return nil, fmt.Errorf("condition references unknown selection %q", name)
}

// quickFirst orders the operands of "and" and "or" so that quick selections are
// evaluated first. The result stays the same. It returns the cost of c.
func quickFirst(c cond, sels []selection) int {
	sorted := func(cs []cond) int {
		slices.SortStableFunc(cs, func(a, b cond) int { return quickFirst(a, sels) - quickFirst(b, sels) })
		return quickFirst(cs[0], sels)
	}
	switch c := c.(type) {
	case condRef:
		return sels[c].cost()
	case condNot:
		return quickFirst(c.x, sels)
	case condAnd:
		return sorted(c)
	case condOr:
		return sorted(c)
	case condOf:
		n := 0
		for _, i := range c.idx {
			n = max(n, sels[i].cost())
		}
		return n
	}
	return 0
}
