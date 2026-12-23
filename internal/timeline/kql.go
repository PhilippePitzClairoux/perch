package timeline

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// This file reads the query language of the Timeline, which is that of Kibana
// (KQL): `comm: curl and not dst_port: (80 or 443)`. An expression is
// evaluated by the database, see sql, or on a record in memory, see eval.

// Bounds on what a query may ask of the database.
const (
	maxQueryLen   = 8192
	maxQueryTerms = 200
	maxQueryDepth = 40
	maxWildcards  = 10
)

// QueryError says what is wrong with a query, and where.
type QueryError struct {
	Msg string `json:"error"`
	Pos int    `json:"pos"` // in characters
}

func (e *QueryError) Error() string { return e.Msg }

// expr is a parsed query.
type expr struct {
	op    string // "and", "or", "not", or "" for a condition
	sub   []*expr
	field *field // nil for a search in the whole record
	test  *test
}

// literal is a value in a query, split at its wildcards.
type literal struct {
	parts []string
	pos   int
}

func (l literal) wild() bool   { return len(l.parts) > 1 }
func (l literal) text() string { return strings.Join(l.parts, "*") }
func (l literal) like() string {
	ps := make([]string, len(l.parts))
	for i, p := range l.parts {
		ps[i] = likeEscaper.Replace(p)
	}
	return strings.Join(ps, "%")
}

type parser struct {
	in    []rune
	pos   int
	terms int
	depth int
	now   time.Time
}

// parseQuery returns nil for an empty query.
func parseQuery(s string, now time.Time) (e *expr, err error) {
	if len(s) > maxQueryLen {
		return nil, &QueryError{"the query is too long", 0}
	}
	p := &parser{in: []rune(s), now: now}
	defer func() {
		if r := recover(); r != nil {
			q, ok := r.(*QueryError)
			if !ok {
				panic(r)
			}
			e, err = nil, q
		}
	}()
	if p.space(); p.end() {
		return nil, nil
	}
	e = p.or()
	if !p.end() {
		p.fail(p.pos, "there is a ) without a (")
	}
	return e, nil
}

func (p *parser) fail(pos int, format string, args ...any) {
	panic(&QueryError{fmt.Sprintf(format, args...), pos})
}

func (p *parser) end() bool { return p.pos >= len(p.in) }

func (p *parser) peek() rune {
	if p.end() {
		return 0
	}
	return p.in[p.pos]
}

func (p *parser) space() {
	for !p.end() && unicode.IsSpace(p.in[p.pos]) {
		p.pos++
	}
}

// keyword takes the word w if it comes next.
func (p *parser) keyword(w string) bool {
	if !p.atKeyword(w) {
		return false
	}
	p.pos += len(w)
	p.space()
	return true
}

func (p *parser) atKeyword(w string) bool {
	end := p.pos + len(w)
	return end <= len(p.in) && strings.EqualFold(string(p.in[p.pos:end]), w) &&
		(end == len(p.in) || unicode.IsSpace(p.in[end]) || strings.ContainsRune(`()"`, p.in[end]))
}

func (p *parser) nest() func() {
	if p.depth++; p.depth > maxQueryDepth {
		p.fail(p.pos, "the query is nested too deeply")
	}
	return func() { p.depth-- }
}

func join(op string, sub []*expr) *expr {
	if len(sub) == 1 {
		return sub[0]
	}
	return &expr{op: op, sub: sub}
}

func (p *parser) or() *expr {
	defer p.nest()()
	sub := []*expr{p.and()}
	for p.keyword("or") {
		sub = append(sub, p.and())
	}
	return join("or", sub)
}

// and reads conditions, between which the word may be left out.
func (p *parser) and() *expr {
	sub := []*expr{p.not()}
	for {
		p.space()
		if !p.keyword("and") && (p.end() || p.peek() == ')' || p.atKeyword("or")) {
			return join("and", sub)
		}
		sub = append(sub, p.not())
	}
}

func (p *parser) not() *expr {
	if p.keyword("not") {
		defer p.nest()()
		return &expr{op: "not", sub: []*expr{p.not()}}
	}
	if p.end() {
		p.fail(p.pos, "the query ends too early")
	}
	switch p.peek() {
	case '(':
		return p.group(p.or)
	case ')':
		p.fail(p.pos, "something is missing before the )")
	case ':', '<', '>':
		p.fail(p.pos, "the name of a field is missing before the %c", p.peek())
	case '{', '}':
		p.fail(p.pos, `{ } are not supported; write the full name, like answers.data: "1.2.3.4"`)
	}
	if name, op := p.fieldAhead(); name != "" {
		start := p.pos
		f, hint := lookupField(name)
		if f == nil {
			p.fail(start, "there is no field %q%s. To search for text with a %c in it, put it in quotes", name, hint, op[0])
		}
		p.pos += utf8.RuneCountInString(name)
		p.space()
		p.pos += len(op)
		p.space()
		return p.value(f, op)
	}
	return p.leaf(nil, ":", p.literal(false))
}

func (p *parser) group(read func() *expr) *expr {
	start := p.pos
	p.pos++
	p.space()
	e := read()
	if p.space(); p.peek() != ')' {
		p.fail(start, "this ( is not closed")
	}
	p.pos++
	p.space()
	return e
}

// fieldAhead returns the field name and the operator that come next, if so.
func (p *parser) fieldAhead() (name, op string) {
	i := p.pos
	for i < len(p.in) && (p.in[i] == '_' || p.in[i] == '.' || p.in[i] == '@' || p.in[i] == '-' ||
		unicode.IsLetter(p.in[i]) || unicode.IsDigit(p.in[i])) {
		i++
	}
	name = string(p.in[p.pos:i])
	if name == "" {
		return "", ""
	}
	end := p.wordEnd(p.pos)
	word := string(p.in[p.pos:end])
	if isAddress(word) || strings.Contains(word, "://") {
		return "", ""
	}
	for i < len(p.in) && unicode.IsSpace(p.in[i]) {
		i++
	}
	if i == len(p.in) {
		return "", ""
	}
	switch c := p.in[i]; {
	case c == ':':
		return name, ":"
	case (c == '<' || c == '>') && i+1 < len(p.in) && p.in[i+1] == '=':
		return name, string(c) + "="
	case c == '<' || c == '>':
		return name, string(c)
	}
	return "", ""
}

func isAddress(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddrPort(s)
	return err == nil
}

// wordEnd returns where the word at i ends.
func (p *parser) wordEnd(i int) int {
	for i < len(p.in) && !unicode.IsSpace(p.in[i]) && !strings.ContainsRune(`()"`, p.in[i]) {
		if p.in[i] == '\\' && i+1 < len(p.in) {
			i++
		}
		i++
	}
	return i
}

// value reads what follows the operator: a value, or several in parentheses.
func (p *parser) value(f *field, op string) *expr {
	defer p.nest()()
	if p.end() {
		p.fail(p.pos, "a value is missing after %s%s", f.Name, op)
	}
	if p.peek() == '(' && op == ":" {
		return p.group(func() *expr { return p.values(f) })
	}
	return p.leaf(f, op, p.literal(true))
}

// values reads the inside of the parentheses in `field: (a or b)`.
func (p *parser) values(f *field) *expr {
	var alt []*expr
	for {
		var all []*expr
		for {
			negate := p.keyword("not")
			v := p.value(f, ":")
			if negate {
				v = &expr{op: "not", sub: []*expr{v}}
			}
			all = append(all, v)
			if p.space(); !p.keyword("and") {
				break
			}
		}
		alt = append(alt, join("and", all))
		if !p.keyword("or") {
			return join("or", alt)
		}
	}
}

// literal reads a value: text in quotes, or words up to the next part of the
// query.
func (p *parser) literal(isValue bool) literal {
	l := literal{pos: p.pos}
	var cur strings.Builder
	flush := func() { l.parts = append(l.parts, cur.String()); cur.Reset() }
	if p.peek() == '"' {
		start := p.pos
		for p.pos++; ; p.pos++ {
			if p.end() {
				p.fail(start, "this quote is not closed")
			}
			c := p.in[p.pos]
			if c == '"' {
				break
			}
			if c == '\\' && p.pos+1 < len(p.in) && (p.in[p.pos+1] == '"' || p.in[p.pos+1] == '\\') {
				p.pos++
				c = p.in[p.pos]
			}
			cur.WriteRune(c)
		}
		p.pos++
		p.space()
		flush()
		return l
	}
	for first := true; ; first = false {
		if p.end() || strings.ContainsRune(`()"`, p.peek()) || p.atKeyword("and") || p.atKeyword("or") ||
			!first && p.atKeyword("not") {
			break
		}
		if !first {
			if name, _ := p.fieldAhead(); name != "" {
				if f, _ := lookupField(name); f != nil || !isValue {
					break
				}
			}
			cur.WriteByte(' ')
		}
		for end := p.wordEnd(p.pos); p.pos < end; p.pos++ {
			switch c := p.in[p.pos]; {
			case c == '\\' && p.pos+1 < end:
				p.pos++
				cur.WriteRune(p.in[p.pos])
			case c == '*':
				flush()
			default:
				cur.WriteRune(c)
			}
		}
		p.space()
	}
	flush()
	if len(l.parts) == 1 && l.parts[0] == "" {
		p.fail(l.pos, "a value is missing here")
	}
	if len(l.parts) > maxWildcards+1 {
		p.fail(l.pos, "there are too many * in this value")
	}
	return l
}

func (p *parser) leaf(f *field, op string, l literal) *expr {
	if p.terms++; p.terms > maxQueryTerms {
		p.fail(l.pos, "the query has too many conditions")
	}
	t, msg := newTest(f, op, l, p.now)
	if msg != "" {
		p.fail(l.pos, "%s", msg)
	}
	return &expr{field: f, test: t}
}

// test is a condition on one value.
type test struct {
	op     string
	kind   string
	lit    literal
	num    float64
	lo, hi int64        // of a time, in nanoseconds; hi is excluded
	net    netip.Prefix // of an address
	truth  bool
}

const severityHint = "the severities are info, low, medium, high and critical"

// newTest checks that a value suits a field. It returns what is wrong if not.
func newTest(f *field, op string, l literal, now time.Time) (*test, string) {
	t := &test{op: op, lit: l, kind: "text"}
	if f == nil {
		return t, ""
	}
	t.kind = f.Kind
	text := l.text()
	if op == ":" && l.wild() && strings.Trim(text, "*") == "" {
		t.op = "exists"
		return t, ""
	}
	switch f.Kind {
	case "number":
		n, err := strconv.ParseFloat(text, 64)
		if err != nil && (op != ":" || !l.wild()) {
			return nil, fmt.Sprintf("%s is a number, so it cannot be compared with %q", f.Name, text)
		}
		if l.wild() {
			t.kind = "string"
		}
		t.num = n
	case "any":
		n, err := strconv.ParseFloat(text, 64)
		if err != nil && op != ":" {
			return nil, fmt.Sprintf("%s needs a number", op)
		}
		t.num = n
	case "true or false":
		switch strings.ToLower(text) {
		case "true":
			t.truth = true
		case "false":
		default:
			return nil, f.Name + " is true or false"
		}
		if op != ":" {
			return nil, fmt.Sprintf("%s does not work with %s", op, f.Name)
		}
	case "severity":
		rank, ok := sevRank[strings.ToLower(text)]
		if !ok && !l.wild() || l.wild() && op != ":" {
			return nil, severityHint
		}
		if t.num = float64(rank); op == ":" {
			t.kind = "string"
		}
	case "time":
		var ok bool
		if t.lo, t.hi, ok = parseWhen(text, now); !ok {
			return nil, "a time looks like 2026-12-31, \"2026-12-31 23:59\" or now-15m (s, m, h, d or w)"
		}
	default:
		if op != ":" {
			return nil, fmt.Sprintf("%s only works with numbers, times and severities, not with %s", op, f.Name)
		}
		if f.Kind == "address" {
			if n, err := netip.ParsePrefix(text); err == nil {
				if !n.Addr().Is4() {
					return nil, "ranges only work for IPv4; for IPv6 write the start and a *, like 2001:db8:*"
				}
				t.net = n.Masked()
			} else {
				t.kind = "string"
			}
		}
	}
	return t, ""
}

var whenFormats = []struct {
	layout string
	spans  time.Duration // 0 for a day, which is not always 24 hours
}{
	{"2006-01-02", 0}, {"2006-01-02 15:04", time.Minute}, {"2006-01-02T15:04", time.Minute},
	{"2006-01-02 15:04:05", time.Second}, {"2006-01-02T15:04:05", time.Second},
	{"2006-01-02 15:04:05.000", time.Millisecond}, {time.RFC3339Nano, 1},
}

// parseWhen returns the span of time that s stands for.
func parseWhen(s string, now time.Time) (lo, hi int64, ok bool) {
	if rest, found := strings.CutPrefix(strings.ToLower(s), "now"); found {
		t := now
		if rest != "" {
			unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[rest[len(rest)-1]]
			n, err := strconv.Atoi(rest[:len(rest)-1])
			if err != nil || unit == 0 || rest[0] != '-' && rest[0] != '+' || n > 36500 || n < -100000 {
				return 0, 0, false
			}
			t = now.Add(time.Duration(n) * unit)
		}
		return t.UnixNano(), t.UnixNano() + 1, true
	}
	for _, f := range whenFormats {
		t, err := time.ParseInLocation(f.layout, s, now.Location())
		if err != nil {
			continue
		}
		end := t.Add(f.spans)
		if f.spans == 0 {
			end = t.AddDate(0, 0, 1)
		}
		return t.UnixNano(), end.UnixNano(), true
	}
	return 0, 0, false
}

// like is the pattern for the test, which searches within long texts.
func (t *test) like() string {
	if t.kind == "text" {
		return "%" + t.lit.like() + "%"
	}
	return t.lit.like()
}

const sevSQL = `CASE lower(%s) WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2 WHEN 'high' THEN 3 WHEN 'critical' THEN 4 END`

// sql is the condition on v, an SQL expression.
func (t *test) sql(v string) (string, []any) {
	if t.op == "exists" {
		return "(" + v + " IS NOT NULL AND " + v + " <> '')", nil
	}
	cmp := t.op
	if cmp == ":" {
		cmp = "="
	}
	switch t.kind {
	case "true or false":
		if t.truth {
			return "coalesce(" + v + ", 0) <> 0", nil
		}
		return "coalesce(" + v + ", 0) = 0", nil
	case "number":
		return v + " " + cmp + " ?", []any{t.num}
	case "any":
		if t.op != ":" {
			return "(typeof(" + v + ") IN ('integer', 'real') AND " + v + " " + cmp + " ?)", []any{t.num}
		}
	case "severity":
		return fmt.Sprintf(sevSQL, v) + " " + cmp + " ?", []any{t.num}
	case "time":
		switch t.op {
		case ">":
			return v + " >= ?", []any{t.hi}
		case ">=":
			return v + " >= ?", []any{t.lo}
		case "<":
			return v + " < ?", []any{t.lo}
		case "<=":
			return v + " < ?", []any{t.hi}
		}
		return "(" + v + " >= ? AND " + v + " < ?)", []any{t.lo, t.hi}
	case "address":
		return t.netSQL(v)
	}
	if t.kind != "text" && t.kind != "any" && !t.lit.wild() {
		return v + " = ? COLLATE NOCASE", []any{t.lit.text()}
	}
	return "CAST(" + v + ` AS TEXT) LIKE ? ESCAPE '\'`, []any{t.like()}
}

// netSQL compares the whole bytes of a network as text, and the next one as a
// number.
func (t *test) netSQL(v string) (string, []any) {
	ip, bits := t.net.Addr().As4(), t.net.Bits()
	pre := ""
	for _, b := range ip[:bits/8] {
		pre += strconv.Itoa(int(b)) + "."
	}
	if bits == 32 {
		return v + " = ?", []any{strings.TrimSuffix(pre, ".")}
	}
	cond, args := "("+v+" LIKE ? AND "+v+" NOT LIKE '%:%'", []any{pre + strings.TrimSuffix(strings.Repeat("%.", 4-bits/8), ".")}
	if bits%8 != 0 {
		lo := int(ip[bits/8])
		cond += fmt.Sprintf(" AND CAST(substr(%s, %d) AS INTEGER) BETWEEN ? AND ?", v, len(pre)+1)
		args = append(args, lo, lo+1<<(8-bits%8)-1)
	}
	return cond + ")", args
}

// sql translates the expression.
func (e *expr) sql() (string, []any) {
	switch e.op {
	case "not":
		c, args := e.sub[0].sql()
		return "NOT coalesce(" + c + ", 0)", args // also if the field is missing
	case "and", "or":
		var conds []string
		var args []any
		for _, s := range e.sub {
			c, as := s.sql()
			conds = append(conds, c)
			args = append(args, as...)
		}
		return "(" + strings.Join(conds, " "+strings.ToUpper(e.op)+" ") + ")", args
	}
	if e.field == nil {
		pat := e.test.like()
		return textSQL, []any{pat, pat, pat}
	}
	return e.field.sql(e.test)
}

// textSQL searches in everything. raw is the whole record, but as JSON, with
// some characters escaped.
const textSQL = `(CAST(raw AS TEXT) LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\' OR comm LIKE ? ESCAPE '\')`

// eval is the counterpart of sql for a record in memory.
func (e *expr) eval(r *Record) bool {
	return e.evalJSON(r, func() map[string]any {
		var m map[string]any
		b, _ := json.Marshal(r)
		json.Unmarshal(b, &m)
		return m
	}())
}

func (e *expr) evalJSON(r *Record, m map[string]any) bool {
	switch e.op {
	case "not":
		return !e.sub[0].evalJSON(r, m)
	case "and", "or":
		for _, s := range e.sub {
			if s.evalJSON(r, m) == (e.op == "or") {
				return e.op == "or"
			}
		}
		return e.op == "and"
	}
	if e.field == nil {
		return matchStar("*"+strings.ToLower(e.test.lit.text())+"*", r.search)
	}
	if e.field.Name == "time" {
		return e.test.matches(float64(r.Time.UnixNano()))
	}
	for _, p := range e.field.places {
		if p.applies(r, m, e.test) {
			for _, v := range p.values(m) {
				if e.test.matches(v) {
					return true
				}
			}
		}
	}
	return false
}

// matches is the condition on a value decoded from JSON, nil if missing.
func (t *test) matches(v any) bool {
	if t.kind == "true or false" && t.op != "exists" {
		b, _ := v.(bool)
		return b == t.truth
	}
	if v == nil {
		return false
	}
	s, isText := v.(string)
	if !isText {
		b, _ := json.Marshal(v)
		s = string(b)
	}
	if t.op == "exists" {
		return s != ""
	}
	n, isNum := v.(float64)
	compare := func(a, b float64) bool {
		switch t.op {
		case ">":
			return a > b
		case ">=":
			return a >= b
		case "<":
			return a < b
		case "<=":
			return a <= b
		}
		return a == b
	}
	switch t.kind {
	case "number":
		return isNum && compare(n, t.num)
	case "any":
		if t.op != ":" {
			return isNum && compare(n, t.num)
		}
	case "severity":
		rank, ok := sevRank[strings.ToLower(s)]
		return ok && compare(float64(rank), t.num)
	case "time":
		ts := int64(n)
		switch t.op {
		case ">":
			return ts >= t.hi
		case ">=":
			return ts >= t.lo
		case "<":
			return ts < t.lo
		case "<=":
			return ts < t.hi
		}
		return ts >= t.lo && ts < t.hi
	case "address":
		a, err := netip.ParseAddr(s)
		return err == nil && t.net.Contains(a)
	}
	pat := strings.ToLower(t.lit.text())
	if t.kind == "text" {
		pat = "*" + pat + "*"
	}
	if !t.lit.wild() && t.kind != "text" {
		return strings.ToLower(s) == pat
	}
	return matchStar(pat, strings.ToLower(s))
}
