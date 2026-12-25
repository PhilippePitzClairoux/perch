package rules

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// pattern is a regular expression that first looks for the literal text without
// which it cannot match. Nearly all events match nearly none of the rules, and
// this is several times faster than finding that out with the expression.
type pattern struct {
	re *regexp.Regexp
	// needles: every match contains at least one of them. Empty if unknown.
	needles []string
	// fold means that the needles are in lower case and case does not matter.
	fold bool
}

// maxNeedles is where looking for the literals stops being the faster way.
const maxNeedles = 48

func compilePattern(expr string) (*pattern, error) {
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	p := &pattern{re: re}
	if tree, err := syntax.Parse(expr, syntax.Perl); err == nil { // as regexp.Compile does
		p.needles = needles(tree.Simplify(), &p.fold)
	}
	if len(p.needles) > maxNeedles {
		p.needles = nil
	}
	if p.fold {
		for i, n := range p.needles {
			p.needles[i] = strings.ToLower(n)
		}
	}
	return p, nil
}

// MatchString reports whether s contains a match.
func (p *pattern) MatchString(s string) bool { return p.possible(s) && p.re.MatchString(s) }

// possible reports whether s may match.
func (p *pattern) possible(s string) bool {
	if len(p.needles) == 0 {
		return true
	}
	if p.fold {
		// Outside ASCII, letters can have more than two forms: (?i)k also
		// matches the Kelvin sign.
		for i := range len(s) {
			if s[i] >= utf8.RuneSelf {
				return true
			}
		}
		s = strings.ToLower(s)
	}
	for _, n := range p.needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// needles returns literals of which every match of re contains at least one, or
// nil if there are none. It sets fold if one of them ignores case.
func needles(re *syntax.Regexp, fold *bool) []string {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 {
			for _, r := range re.Rune {
				if r >= utf8.RuneSelf {
					return nil
				}
			}
			*fold = true
		}
		return []string{string(re.Rune)}
	case syntax.OpCapture, syntax.OpPlus:
		return needles(re.Sub[0], fold)
	case syntax.OpRepeat:
		if re.Min > 0 {
			return needles(re.Sub[0], fold)
		}
	case syntax.OpConcat: // all parts are needed, so take the most telling one
		var best []string
		for _, sub := range re.Sub {
			if n := needles(sub, fold); shortest(n) > shortest(best) {
				best = n
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			n := needles(sub, fold)
			if n == nil {
				return nil
			}
			all = append(all, n...)
		}
		return all
	}
	return nil
}

func shortest(needles []string) int {
	if len(needles) == 0 {
		return 0
	}
	n := len(needles[0])
	for _, s := range needles {
		n = min(n, len(s))
	}
	return n
}
