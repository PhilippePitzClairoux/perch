package clamav

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
)

// pattern is one hexadecimal body signature: segments of bytes that follow
// each other with gaps in between.
type pattern struct {
	off  offset
	fold bool // letters match in both cases
	segs []segment
	best int // the segment whose literal is the least likely to occur by chance
}

type segment struct {
	min, max int // distance from the end of the segment before
	nodes    []node

	// The longest run of fixed bytes, and how far from the start of the
	// segment it can be. Without one, every place has to be tried.
	lit   []byte
	reach []int
	size  int // fewest bytes that match
}

type nodeKind uint8

const (
	nodeBytes nodeKind = iota
	nodeAlt            // one of alts
	nodeClass          // a kind of character: B, L or W
)

type node struct {
	kind      nodeKind
	not       bool
	edge      int8 // nodeClass at the start (-1) or end (1) of a segment: takes no bytes
	class     byte
	wide      bool
	val, mask []byte
	alts      [][]node
	n         int // nodeAlt with not: length of each
}

const (
	unbounded = math.MaxInt
	maxReach  = 64      // distances from the start of a segment to its literal
	maxEnds   = 1 << 16 // places tracked for a gap of limited size
)

var errPattern = errors.New("not a pattern perch understands")

type parser struct {
	s          string
	fold, wide bool
}

// parsePattern compiles a body signature. fold ignores the case of letters;
// wide puts a zero byte after each byte; word wants no letter or digit on
// either side.
func parsePattern(s, off string, fold, wide, word bool) (*pattern, error) {
	o, err := parseOffset(off)
	if err != nil {
		return nil, err
	}
	if word {
		s = "(W)" + s + "(W)"
	}
	p := &parser{s, fold, wide}
	pat := &pattern{off: o, fold: fold}
	seg := segment{}
	flush := func() error {
		if len(seg.nodes) == 0 {
			return errPattern
		}
		seg.finish()
		pat.segs = append(pat.segs, seg)
		return nil
	}
	for p.s != "" {
		var min, max int
		switch p.s[0] {
		case '*':
			min, max, p.s = 0, unbounded, p.s[1:]
		case '{', '[':
			end := strings.IndexByte(p.s, p.s[0]+2) // '}' or ']'
			if end < 0 {
				return nil, errPattern
			}
			if min, max, err = parseGap(p.s[1:end]); err != nil {
				return nil, err
			}
			p.s = p.s[end+1:]
			if min == max && min <= 128 && len(seg.nodes) > 0 {
				seg.put(make([]byte, min), make([]byte, min))
				continue
			}
		default:
			if err := p.element(&seg.nodes, 0); err != nil {
				return nil, err
			}
			continue
		}
		if err := flush(); err != nil {
			return nil, err
		}
		seg = segment{min: min, max: max}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	score := -1
	for i := range pat.segs {
		if s := rarity(pat.segs[i].lit); len(pat.segs[i].lit) >= 2 && s > score {
			pat.best, score = i, s
		}
	}
	if score < 0 {
		return nil, errPattern // would match nearly anything
	}
	return pat, nil
}

func parseGap(s string) (min, max int, err error) {
	a, b, isRange := strings.Cut(s, "-")
	if a != "" {
		if min, err = strconv.Atoi(a); err != nil {
			return 0, 0, err
		}
	}
	switch {
	case !isRange:
		max = min
	case b == "":
		max = unbounded
	default:
		if max, err = strconv.Atoi(b); err != nil {
			return 0, 0, err
		}
	}
	if min < 0 || max < min || a == "" && !isRange || max != unbounded && max > 1<<31 {
		return 0, 0, errPattern
	}
	return min, max, nil
}

func (s *segment) put(val, mask []byte) { s.nodes = appendBytes(s.nodes, val, mask) }

func appendBytes(nodes []node, val, mask []byte) []node {
	if n := len(nodes); n > 0 && nodes[n-1].kind == nodeBytes {
		nodes[n-1].val = append(nodes[n-1].val, val...)
		nodes[n-1].mask = append(nodes[n-1].mask, mask...)
		return nodes
	}
	return append(nodes, node{kind: nodeBytes, val: val, mask: mask})
}

// element parses one byte or one group in brackets.
func (p *parser) element(to *[]node, depth int) error {
	not := strings.HasPrefix(p.s, "!(")
	if not {
		p.s = p.s[1:]
	}
	if p.s[0] == '(' {
		if len(p.s) >= 3 && p.s[2] == ')' && strings.IndexByte("BLW", p.s[1]) >= 0 {
			*to = append(*to, node{kind: nodeClass, class: p.s[1], not: not, wide: p.wide})
			p.s = p.s[3:]
			return nil
		}
		if depth > 15 {
			return errPattern
		}
		p.s = p.s[1:]
		alt := node{kind: nodeAlt, not: not, alts: [][]node{nil}}
		for {
			if p.s == "" {
				return errPattern
			}
			last := &alt.alts[len(alt.alts)-1]
			if c := p.s[0]; c == '|' || c == ')' {
				if len(*last) == 0 {
					return errPattern
				}
				p.s = p.s[1:]
				if c == ')' {
					break
				}
				alt.alts = append(alt.alts, nil)
				continue
			}
			if err := p.element(last, depth+1); err != nil {
				return err
			}
		}
		if not {
			for i, a := range alt.alts {
				ls := lengths(a, []int{0})
				if len(ls) != 1 || i > 0 && ls[0] != alt.n {
					return errPattern
				}
				alt.n = ls[0]
			}
		}
		*to = append(*to, alt)
		return nil
	}
	if len(p.s) < 2 {
		return errPattern
	}
	var val, mask byte
	for i, shift := range []int{4, 0} {
		c := p.s[i]
		if c == '?' {
			continue
		}
		d, err := strconv.ParseUint(string(c), 16, 8)
		if err != nil {
			return errPattern
		}
		val |= byte(d) << shift
		mask |= 0xf << shift
	}
	p.s = p.s[2:]
	if p.fold && mask == 0xff {
		val = lower[val]
	}
	*to = appendBytes(*to, []byte{val}, []byte{mask})
	if p.wide {
		*to = appendBytes(*to, []byte{0}, []byte{0xff})
	}
	return nil
}

// lengths returns every length that nodes can match, added to each of from,
// or nil if these are too many.
func lengths(nodes []node, from []int) []int {
	for i := range nodes {
		var out []int
		switch n := &nodes[i]; {
		case n.kind == nodeBytes:
			for _, l := range from {
				out = append(out, l+len(n.val))
			}
		case n.kind == nodeClass && n.edge != 0:
			continue
		case n.kind == nodeClass:
			for _, l := range from {
				out = append(out, l+1)
				if n.class == 'L' {
					out = append(out, l+2)
				}
			}
		default:
			for _, a := range n.alts {
				l := lengths(a, from)
				if l == nil {
					return nil
				}
				out = append(out, l...)
			}
		}
		slices.Sort(out)
		if from = slices.Compact(out); len(from) > maxReach {
			return nil
		}
	}
	return from
}

func (s *segment) finish() {
	if n := &s.nodes[0]; n.kind == nodeClass {
		n.edge = -1
	}
	if n := &s.nodes[len(s.nodes)-1]; n.kind == nodeClass && len(s.nodes) > 1 {
		n.edge = 1
	}
	best := -1
	for i := range s.nodes {
		n := &s.nodes[i]
		s.size += n.least()
		if n.kind != nodeBytes {
			continue
		}
		n.val, n.mask = slices.Clip(n.val), slices.Clip(n.mask)
		for at := 0; at < len(n.val); {
			end := at
			for end < len(n.val) && n.mask[end] == 0xff {
				end++
			}
			if score := rarity(n.val[at:end]); end > at && score > best {
				if reach := lengths(s.nodes[:i], []int{at}); reach != nil {
					s.lit, s.reach, best = n.val[at:end], reach, score
				}
			}
			at = end + 1
		}
	}
}

func (n *node) least() int {
	switch {
	case n.kind == nodeBytes:
		return len(n.val)
	case n.edge != 0:
		return 0
	case n.kind == nodeClass:
		return 1
	}
	least := unbounded
	for _, a := range n.alts {
		sum := 0
		for i := range a {
			sum += a[i].least()
		}
		least = min(least, sum)
	}
	return least
}

// rarity estimates how seldom a run of bytes occurs by chance.
func rarity(lit []byte) int {
	score := 0
	for i, b := range lit {
		if i > 0 && b == lit[i-1] {
			score++ // repeated bytes are common
			continue
		}
		score += int(weight[b])
	}
	return score
}

var weight, lower [256]byte

func init() {
	for i := range weight {
		weight[i], lower[i] = 8, byte(i)
		if i >= 'A' && i <= 'Z' {
			lower[i] += 'a' - 'A'
		}
	}
	for _, b := range []byte(" etaoinsrlcdu._/-\n") {
		weight[b] = 5
	}
	for _, b := range []byte{0x01, 0x48, 0x89, 0x8b, 0x90, 0xe8, 0x24, 0xc0} {
		weight[b] = 4 // frequent in machine code
	}
	weight[0xff], weight[0x00] = 2, 1
}

func isAlnum(b byte) bool {
	return b >= '0' && b <= '9' || lower[b] >= 'a' && lower[b] <= 'z'
}

// atEdge checks a character class next to the bytes that a segment takes.
func (n *node) atEdge(data []byte, at int) bool {
	var ok bool
	if n.edge < 0 {
		switch {
		case at == 0:
			ok = true
		case n.class == 'B':
			ok = strings.IndexByte(" -/_.<@", data[at-1]) >= 0
		case n.class == 'L':
			ok = data[at-1] == '\n'
		case n.wide && at >= 2:
			ok = !(isAlnum(data[at-2]) && data[at-1] == 0)
		default:
			ok = !isAlnum(data[at-1])
		}
		return ok != n.not
	}
	switch {
	case at >= len(data):
		ok = true
	case n.class == 'B':
		ok = strings.IndexByte(" -/_\n\r\"'=>", data[at]) >= 0
	case n.class == 'L':
		ok = data[at] == '\n' || data[at] == '\r' && at+1 < len(data) && data[at+1] == '\n'
	case n.wide && at+1 < len(data):
		ok = !(isAlnum(data[at]) && data[at+1] == 0)
	default:
		ok = !isAlnum(data[at])
	}
	return ok != n.not
}

// inside matches a character class that takes bytes itself.
func (n *node) inside(data []byte, at int) (end int, ok bool) {
	if at >= len(data) {
		return 0, false
	}
	end = at + 1
	switch b := data[at]; n.class {
	case 'B':
		ok = strings.IndexByte(" -/_.<@\n\r\"'=>", b) >= 0
	case 'L':
		ok = b == '\n'
		if b == '\r' && end < len(data) && data[end] == '\n' {
			ok = true
			end++
		}
	default:
		ok = !isAlnum(b)
	}
	return end, ok != n.not
}

// match matches nodes, then those in rest, against data from at on.
func match(nodes []node, rest *tail, data []byte, at int, fold bool) (end int, ok bool) {
	for i := range nodes {
		n := &nodes[i]
		switch n.kind {
		case nodeBytes:
			if len(data)-at < len(n.val) {
				return 0, false
			}
			d := data[at : at+len(n.val)]
			for j, v := range n.val {
				b := d[j]
				if m := n.mask[j]; m != 0xff {
					b &= m
				} else if fold {
					b = lower[b]
				}
				if b != v {
					return 0, false
				}
			}
			at += len(n.val)
		case nodeClass:
			if n.edge != 0 {
				if !n.atEdge(data, at) {
					return 0, false
				}
				continue
			}
			if at, ok = n.inside(data, at); !ok {
				return 0, false
			}
		case nodeAlt:
			if n.not {
				if len(data)-at < n.n {
					return 0, false
				}
				for _, a := range n.alts {
					if _, ok := match(a, nil, data, at, fold); ok {
						return 0, false
					}
				}
				at += n.n
				continue
			}
			next := &tail{nodes[i+1:], rest}
			for _, a := range n.alts {
				if end, ok := match(a, next, data, at, fold); ok {
					return end, true
				}
			}
			return 0, false
		}
	}
	if rest != nil {
		return match(rest.nodes, rest.next, data, at, fold)
	}
	return at, true
}

// tail is what must still match after the end of a group.
type tail struct {
	nodes []node
	next  *tail
}

// index finds lit in data from at on.
func index(data, lit []byte, at int, fold bool) int {
	if at > len(data) {
		return -1
	}
	if !fold {
		if i := bytes.Index(data[at:], lit); i >= 0 {
			return at + i
		}
		return -1
	}
	low, up := lit[0], lit[0]
	if low >= 'a' && low <= 'z' {
		up -= 'a' - 'A'
	}
next:
	for ; at+len(lit) <= len(data); at++ {
		if data[at] != low && data[at] != up {
			continue
		}
		for j, v := range lit {
			if lower[data[at+j]] != v {
				continue next
			}
		}
		return at
	}
	return -1
}

// each calls f for every place where the segment matches with a start from lo
// to hi, in the order of its literal, until f returns false.
func (s *segment) each(c *content, fold bool, lo, hi int, f func(start, end int) bool) {
	data := c.data
	lo = max(lo, 0)
	hi = min(hi, len(data)-s.size)
	if lo > hi {
		return
	}
	if s.lit == nil || hi-lo < 16 {
		for at := lo; at <= hi; at++ {
			if at&0xffff == 0 && c.late() {
				return
			}
			if end, ok := match(s.nodes, nil, data, at, fold); ok && !f(at, end) {
				return
			}
		}
		return
	}
	near, far := s.reach[0], s.reach[len(s.reach)-1]
	limit := min(len(data), hi+far+len(s.lit))
	for at, n := lo+near, 0; ; at, n = at+1, n+1 {
		if at = index(data[:limit], s.lit, at, fold); at < 0 || n&0xfff == 0xfff && c.late() {
			return
		}
		for i := len(s.reach) - 1; i >= 0; i-- {
			start := at - s.reach[i]
			if start < lo || start > hi {
				continue
			}
			if end, ok := match(s.nodes, nil, data, start, fold); ok && !f(start, end) {
				return
			}
		}
	}
}

// find counts the places where the pattern matches, up to limit, and returns
// the start of the last one counted. With gaps in the pattern, that is where
// its first segment is found first, as in ClamAV.
func (p *pattern) find(c *content, limit int) (count, last int) {
	lo, hi, ok := p.off.resolve(c)
	if !ok {
		return 0, 0
	}
	// The ends of the segment before, in order. For a gap without a limit,
	// the first is enough.
	var ends []int
	first := -1
	for i := range p.segs {
		s := &p.segs[i]
		final := i == len(p.segs)-1
		if i > 0 {
			lo, hi = ends[0]+s.min, unbounded
			if s.max != unbounded {
				hi = ends[len(ends)-1] + s.max
			}
		}
		var found []int
		seen := -1
		s.each(c, p.fold, lo, hi, func(start, end int) bool {
			if i > 0 && s.max != unbounded {
				// The first end from which this start is not too far.
				j, _ := slices.BinarySearch(ends, start-s.max)
				if j == len(ends) || start-ends[j] < s.min {
					return true
				}
			}
			if final {
				if start != seen {
					count++
					last, seen = start, start
					if first >= 0 {
						last = first
					}
				}
				return count < limit
			}
			if first < 0 {
				first = start
			}
			found = append(found, end)
			return p.segs[i+1].max != unbounded && len(found) < maxEnds
		})
		if final {
			return count, last
		}
		if len(found) == 0 {
			return 0, 0
		}
		slices.Sort(found)
		ends = slices.Compact(found)
	}
	return count, last
}

// offsetKind says what an offset counts from.
type offsetKind uint8

const (
	offAny     offsetKind = iota
	offStart              // of the file
	offEnd                // back from the end of the file
	offEntry              // of the program
	offSection            // start of a section
	offLast               // start of the last section
	offWithin             // anywhere in a section
)

type offset struct {
	kind    offsetKind
	n       int
	shift   int // how much later the match may start
	section int
}

func parseOffset(s string) (offset, error) {
	if s == "*" || s == "" {
		return offset{}, nil
	}
	var o offset
	var err error
	num := func(s string) int {
		n, e := strconv.ParseUint(s, 10, 31)
		if e != nil {
			err = e
		}
		return int(n)
	}
	s, shift, ok := strings.Cut(s, ",")
	if ok {
		o.shift = num(shift)
	}
	switch {
	case strings.HasPrefix(s, "EOF-"):
		o.kind, o.n = offEnd, -num(s[4:])
	case strings.HasPrefix(s, "EP+"):
		o.kind, o.n = offEntry, num(s[3:])
	case strings.HasPrefix(s, "EP-"):
		o.kind, o.n = offEntry, -num(s[3:])
	case strings.HasPrefix(s, "SL+"):
		o.kind, o.n = offLast, num(s[3:])
	case strings.HasPrefix(s, "SE"):
		o.kind, o.section = offWithin, num(s[2:])
	case strings.HasPrefix(s, "S"):
		sec, n, ok := strings.Cut(s[1:], "+")
		if !ok {
			return o, errPattern
		}
		o.kind, o.section, o.n = offSection, num(sec), num(n)
	default:
		o.kind, o.n = offStart, num(s)
	}
	return o, err
}

// resolve returns the first and last place where a match may start.
func (o offset) resolve(c *content) (lo, hi int, ok bool) {
	switch o.kind {
	case offAny:
		return 0, unbounded, true
	case offStart:
		lo = o.n
	case offEnd:
		lo = len(c.data) + o.n
	default:
		x := c.elf()
		if x == nil {
			return 0, 0, false
		}
		switch o.kind {
		case offEntry:
			lo = x.entry + o.n
		case offLast:
			if len(x.sections) == 0 {
				return 0, 0, false
			}
			lo = x.sections[len(x.sections)-1].start + o.n
		default:
			if o.section >= len(x.sections) {
				return 0, 0, false
			}
			s := x.sections[o.section]
			lo = s.start + o.n
			if o.kind == offWithin {
				return lo, lo + s.size + o.shift, lo >= 0
			}
		}
	}
	return lo, lo + o.shift, lo >= 0
}

// elfInfo is what signatures ask about an ELF file, as offsets in the file.
type elfInfo struct {
	entry    int
	sections []elfSection
}

type elfSection struct{ start, size int }

// parseELF reads the headers itself: debug/elf refuses many files that Linux
// runs, and malware is often made so.
func parseELF(data []byte) *elfInfo {
	if len(data) < 52 || string(data[:4]) != "\x7fELF" {
		return nil
	}
	is64 := data[4] == 2
	var bo binary.ByteOrder = binary.LittleEndian
	if data[5] == 2 {
		bo = binary.BigEndian
	}
	word := func(b []byte, at32, at64 int) uint64 {
		if is64 {
			return bo.Uint64(b[at64:])
		}
		return uint64(bo.Uint32(b[at32:]))
	}
	half := func(at32, at64 int) int {
		if is64 {
			at32 = at64
		}
		return int(bo.Uint16(data[at32:]))
	}
	phSize, shSize := 32, 40
	if is64 {
		if len(data) < 64 {
			return nil
		}
		phSize, shSize = 56, 64
	}
	table := func(at uint64, i, size int) []byte {
		if at > uint64(len(data)) || uint64(len(data))-at < uint64((i+1)*size) {
			return nil
		}
		return data[at+uint64(i*size):]
	}
	x := &elfInfo{}
	entry := word(data, 24, 24)
	if entry != 0 {
		found := false
		phoff := word(data, 28, 32)
		for i := range min(half(44, 56), 128) {
			h := table(phoff, i, phSize)
			if h == nil {
				return nil
			}
			vaddr := word(h, 8, 16)
			if vaddr <= entry && entry-vaddr < word(h, 20, 40) {
				x.entry = int(uint32(entry - vaddr + word(h, 4, 8)))
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	shoff := word(data, 32, 40)
	n := half(48, 60)
	if n > 256 {
		return nil
	}
	for i := range n {
		h := table(shoff, i, shSize)
		if h == nil {
			return nil
		}
		x.sections = append(x.sections, elfSection{int(uint32(word(h, 16, 24))), int(uint32(word(h, 20, 32)))})
	}
	return x
}
