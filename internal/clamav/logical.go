package clamav

import (
	"encoding/binary"
	"errors"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// logical is a signature that combines others.
type logical struct {
	name     uint32
	target   int
	expr     *expr
	subs     []sub
	limit    int // counting further than this changes nothing
	size     *[2]int
	entry    *[2]int
	sections *[2]int
}

// sub is one part of a logical signature: patterns, a regular expression, or
// a number to compare.
type sub struct {
	pats []uint32
	re   *regex
	cmp  *compare
}

var errLogical = errors.New("not a logical signature perch understands")

const maxSubs = 64

// expr is a logical expression over the numbers of matches.
type expr struct {
	op          byte // '&', '|', or 0 for a single part
	id          int
	left, right *expr
	mod         byte // '=', '<', '>' or 0
	n, kinds    int  // how many matches, and of how many different parts
}

// parseExpr parses s. & and | bind equally. What is evaluated first is as in
// ClamAV: an expression is split at its first operator, but one in brackets at
// its last.
func parseExpr(s string) (*expr, error) { return parseSplit(s, false, 0) }

func parseSplit(s string, atLast bool, nested int) (*expr, error) {
	if nested > 200 {
		return nil, errLogical
	}
	depth, op := 0, -1
	for i := 0; i < len(s) && (op < 0 || atLast); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return nil, errLogical
			}
		case '&', '|':
			if depth == 0 {
				op = i
			}
		}
	}
	if op >= 0 {
		left, err := parseSplit(s[:op], false, nested+1)
		if err != nil {
			return nil, err
		}
		right, err := parseSplit(s[op+1:], false, nested+1)
		if err != nil {
			return nil, err
		}
		return &expr{op: s[op], left: left, right: right}, nil
	}
	var e *expr
	var err error
	if strings.HasPrefix(s, "(") {
		end := strings.LastIndexByte(s, ')')
		if end < 0 {
			return nil, errLogical
		}
		if e, err = parseSplit(s[1:end], true, nested+1); err != nil {
			return nil, err
		}
		s = s[end+1:]
	} else {
		e = &expr{}
		if e.id, s, err = number(s); err != nil {
			return nil, err
		}
	}
	if s == "" {
		return e, nil
	}
	if strings.IndexByte("=<>", s[0]) < 0 || e.mod != 0 {
		return nil, errLogical
	}
	e.mod = s[0]
	if e.n, s, err = number(s[1:]); err != nil {
		return nil, err
	}
	if strings.HasPrefix(s, ",") {
		if e.kinds, s, err = number(s[1:]); err != nil {
			return nil, err
		}
	}
	if s != "" {
		return nil, errLogical
	}
	return e, nil
}

func number(s string) (int, string, error) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, err := strconv.ParseUint(s[:i], 10, 31)
	return int(n), s[i:], err
}

func (e *expr) walk(f func(*expr)) {
	f(e)
	if e.op != 0 {
		e.left.walk(f)
		e.right.walk(f)
	}
}

// eval evaluates e. count is asked for as few parts as possible.
func (e *expr) eval(count func(id int) int) (ok bool, n int, ids uint64) {
	if e.op == 0 {
		n = count(e.id)
		ok = n > 0
		ids = 1 << e.id
	} else {
		var ln, rn int
		var li, ri uint64
		ok, ln, li = e.left.eval(count)
		if e.op == '&' && !ok {
			// The other side cannot change the result.
		} else {
			var r bool
			r, rn, ri = e.right.eval(count)
			if e.op == '&' {
				ok = r
			} else {
				ok = ok || r
			}
		}
		n, ids = ln+rn, li|ri
		if !ok {
			n, ids = 0, 0
		}
	}
	switch e.mod {
	case '=':
		ok = n == e.n
	case '<':
		ok = n < e.n
	case '>':
		ok = n > e.n
	}
	if e.mod != 0 && e.kinds > 0 {
		kinds := 0
		for i := ids; i != 0; i &= i - 1 {
			kinds++
		}
		ok = ok && kinds >= e.kinds
	}
	if !ok {
		return false, 0, 0
	}
	if e.mod != 0 && e.op != 0 {
		ids = 0 // ClamAV does not count the parts of such a group further out
	}
	return true, n, ids
}

// possible reports whether e can be true if only parts that maybe accepts
// have matches.
func (e *expr) possible(maybe func(id int) bool) bool {
	if e.mod == '<' || e.mod == '=' && e.n == 0 {
		return true
	}
	switch e.op {
	case '&':
		return e.left.possible(maybe) && e.right.possible(maybe)
	case '|':
		return e.left.possible(maybe) || e.right.possible(maybe)
	}
	return maybe(e.id)
}

// split cuts s at each sep that is not inside a /regular expression/.
func split(s string, sep byte, from int) []string {
	var out []string
	start, inside := 0, false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && inside:
			i++
		case s[i] == '/' && len(out) >= from:
			inside = !inside
		case s[i] == sep && !inside:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// regex is a regular expression that is tried once its trigger is true.
type regex struct {
	trigger         *expr
	src             string
	raw             bool // has bytes above 0x7f: match on one character for each byte
	off             offset
	global, limited bool

	once sync.Once
	re   *regexp.Regexp
}

// maxRegex is how much of a file regular expressions see.
const maxRegex = 32 << 20

func parseRegex(s string) (*regex, error) {
	r := &regex{}
	off := "*"
	if p := split(s, ':', 0); len(p) == 2 {
		off, s = p[0], p[1]
	} else if len(p) > 2 {
		return nil, errLogical
	}
	var err error
	if r.off, err = parseOffset(off); err != nil {
		return nil, err
	}
	first, last := strings.IndexByte(s, '/'), strings.LastIndexByte(s, '/')
	if first <= 0 || first == last {
		return nil, errLogical
	}
	if r.trigger, err = parseExpr(s[:first]); err != nil {
		return nil, err
	}
	src, flags := s[first+1:last], "" // Go's (?flags)
	anchored := r.off.kind != offAny && r.off.shift == 0
	for _, f := range s[last+1:] {
		switch f {
		case 'i', 's', 'm', 'U':
			flags += string(f)
		case 'x':
			if strings.ContainsAny(src, " \t#") {
				return nil, errLogical
			}
		case 'E': // $ only at the very end, as always in Go
		case 'A':
			anchored = true
		case 'g':
			r.global = true
		case 'r':
			anchored = false
		case 'e':
			r.limited = true
		default:
			return nil, errLogical
		}
	}
	for i := 0; i < len(src); i++ {
		if src[i] >= utf8.RuneSelf || src[i] == '\\' && i+2 < len(src) && src[i+1] == 'x' && strings.IndexByte("89abcdefABCDEF", src[i+2]) >= 0 {
			r.raw = true
		}
		if src[i] == '\\' {
			i++
		}
	}
	if r.raw {
		src = string(latin1([]byte(src)))
	}
	src = "(?:" + src + ")"
	if anchored {
		src = `\A` + src
	}
	if flags != "" {
		src = "(?" + flags + ")" + src
	}
	r.src = src
	if p, err := syntax.Parse(src, syntax.Perl); err != nil {
		return nil, err
	} else if _, err := syntax.Compile(p.Simplify()); err != nil {
		return nil, err
	}
	return r, nil
}

// latin1 turns every byte into the character with its number.
func latin1(b []byte) []byte {
	out := make([]byte, 0, len(b)+len(b)/4)
	for _, c := range b {
		out = utf8.AppendRune(out, rune(c))
	}
	return out
}

func (r *regex) count(c *content, limit int) int {
	lo, _, ok := r.off.resolve(c)
	if !ok || lo >= len(c.data) || c.late() {
		return 0
	}
	data := c.data[lo:]
	shift := r.off.shift
	if r.off.kind == offWithin {
		_, hi, _ := r.off.resolve(c)
		shift = hi - lo
	}
	if r.limited && shift > 0 {
		data = data[:min(shift, len(data))]
	}
	data = data[:min(maxRegex, len(data))]
	if r.raw {
		data = latin1(data)
	}
	r.once.Do(func() { r.re = regexp.MustCompile(r.src) })
	if !r.global {
		limit = 1
	}
	n := 0
	for _, m := range r.re.FindAllIndex(data, limit) {
		if !r.limited && shift > 0 && m[0] > shift {
			break
		}
		n++
	}
	return n
}

// compare reads a number near a match and compares it.
type compare struct {
	ref, off, size int
	big            bool
	tests          []test
}

type test struct {
	op byte
	n  int64
}

var compareSyntax = regexp.MustCompile(`^(\d{1,2})\((>>|<<)(0x[0-9a-fA-F]+|\d+)#i([lb])e?([1248])#([<>=](?:0x[0-9a-fA-F]+|\d+))(?:,([<>=](?:0x[0-9a-fA-F]+|\d+)))?\)$`)

// parseCompare knows only numbers in binary, not those written as text.
func parseCompare(s string) (*compare, error) {
	m := compareSyntax.FindStringSubmatch(s)
	if m == nil {
		return nil, errLogical
	}
	c := &compare{big: m[4] == "b"}
	c.ref, _ = strconv.Atoi(m[1])
	off, err := strconv.ParseInt(m[3], 0, 32)
	if err != nil {
		return nil, err
	}
	if c.off = int(off); m[2] == "<<" {
		c.off = -c.off
	}
	c.size, _ = strconv.Atoi(m[5])
	for _, t := range m[6:] {
		if t == "" {
			continue
		}
		n, err := strconv.ParseInt(t[1:], 0, 64)
		if err != nil {
			return nil, err
		}
		c.tests = append(c.tests, test{t[0], n})
	}
	return c, nil
}

func (c *compare) holds(data []byte, at int) bool {
	at += c.off
	if at <= 0 || at+c.size > len(data) {
		return false
	}
	var b [8]byte
	var v int64
	if c.big {
		copy(b[8-c.size:], data[at:at+c.size])
		v = int64(binary.BigEndian.Uint64(b[:]))
	} else {
		copy(b[:], data[at:at+c.size])
		v = int64(binary.LittleEndian.Uint64(b[:]))
	}
	for _, t := range c.tests {
		if t.op == '=' && v != t.n || t.op == '<' && v >= t.n || t.op == '>' && v <= t.n {
			return false
		}
	}
	return true
}

// functionLevel is the version of the ClamAV engine that signatures see: that
// of ClamAV 1.4.
const functionLevel = 216

// conditions are the requirements at the start of a logical signature.
type conditions struct {
	target   int
	size     *[2]int
	entry    *[2]int
	sections *[2]int
}

var (
	errOther = errors.New("for files perch does not look into")
	errLevel = errors.New("for another version of ClamAV")
)

func parseConditions(s string) (c conditions, err error) {
	c.target = -1
	for _, a := range strings.Split(s, ",") {
		k, v, _ := strings.Cut(a, ":")
		var r *[2]int
		switch k {
		case "Engine", "FileSize", "EntryPoint", "NumberOfSections":
			lo, hi, ok := strings.Cut(v, "-")
			l, err1 := strconv.ParseUint(lo, 10, 32)
			h, err2 := strconv.ParseUint(hi, 10, 32)
			if !ok || err1 != nil || err2 != nil {
				return c, errLogical
			}
			r = &[2]int{int(l), int(h)}
		}
		switch k {
		case "Target":
			if c.target, err = strconv.Atoi(v); err != nil {
				return c, err
			}
		case "Engine":
			if r[0] > functionLevel || r[1] < functionLevel {
				return c, errLevel
			}
		case "FileSize":
			c.size = r
		case "EntryPoint":
			c.entry = r
		case "NumberOfSections":
			c.sections = r
		case "Container", "Intermediates", "HandlerType", "IconGroup1", "IconGroup2":
			return c, errOther
		default:
			return c, errLogical
		}
	}
	if c.target < 0 {
		return c, errLogical
	}
	return c, nil
}

// parseLogical compiles a line of an .ldb file, "name;conditions;expression;
// parts...", except its name. intern stores a pattern and returns its number.
func parseLogical(f []string, intern func(*pattern, string) uint32) (*logical, error) {
	if len(f) < 4 {
		return nil, errLogical
	}
	c, err := parseConditions(f[1])
	if err != nil {
		return nil, err
	}
	if !wanted(c.target) {
		return nil, errOther
	}
	l := &logical{target: c.target, size: c.size, entry: c.entry, sections: c.sections, limit: 1}
	if l.expr, err = parseExpr(f[2]); err != nil {
		return nil, err
	}
	parts := f[3:]
	if len(parts) > maxSubs {
		return nil, errLogical
	}
	ok := true
	check := func(e *expr) {
		ok = ok && e.id < len(parts)
		if e.mod != 0 {
			l.limit = max(l.limit, e.n+1)
		}
	}
	l.expr.walk(check)
	type parsed struct {
		p   *pattern
		key string
	}
	pats := make([][]parsed, len(parts))
	l.subs = make([]sub, len(parts))
	for i, s := range parts {
		switch {
		case s == "" || s[0] == '$' || strings.HasPrefix(s, "fuzzy_img#"):
			return nil, errLogical
		case strings.IndexByte(s, '/') >= 0:
			if l.subs[i].re, err = parseRegex(s); err != nil {
				return nil, err
			}
			l.subs[i].re.trigger.walk(check)
		case strings.IndexByte(s, '#') >= 0:
			if l.subs[i].cmp, err = parseCompare(s); err != nil {
				return nil, err
			}
			ok = ok && l.subs[i].cmp.ref < len(parts)
			l.limit = unbounded // it is about the last match
		default:
			// [offset:]pattern[::options]
			off, opts := "*", ""
			t := strings.Split(s, ":")
			if len(t) > 4 {
				return nil, errLogical
			}
			if len(t)%2 == 0 {
				off, t = t[0], t[1:]
			}
			if len(t) == 3 {
				opts = t[2]
			}
			if strings.Trim(opts, "ifwa") != "" {
				return nil, errLogical
			}
			fold, wide := strings.Contains(opts, "i"), strings.Contains(opts, "w")
			word := strings.Contains(opts, "f")
			for _, w := range []bool{false, true} {
				if w && !wide || !w && wide && !strings.Contains(opts, "a") {
					continue
				}
				p, err := parsePattern(t[0], off, fold, w, word)
				if err != nil {
					return nil, err
				}
				key := off + ":" + t[0]
				if fold {
					key += ":i"
				}
				if w {
					key += ":w"
				}
				if word {
					key += ":f"
				}
				pats[i] = append(pats[i], parsed{p, key})
			}
		}
	}
	if !ok {
		return nil, errLogical
	}
	// One that is true without any match would fire on every file.
	if t, _, _ := l.expr.eval(func(int) int { return 0 }); t {
		return nil, errLogical
	}
	if !slices.ContainsFunc(pats, func(p []parsed) bool { return len(p) > 0 }) {
		return nil, errLogical
	}
	for i, ps := range pats {
		for _, p := range ps {
			l.subs[i].pats = append(l.subs[i].pats, intern(p.p, p.key))
		}
	}
	return l, nil
}
