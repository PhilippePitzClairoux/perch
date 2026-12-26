package clamav

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kinds of files that signatures are for. ClamAV calls these targets.
const (
	targetAny  = 0
	targetELF  = 6
	targetText = 7
)

func wanted(target int) bool {
	return target == targetAny || target == targetELF || target == targetText
}

// patterns holds the body and logical signatures. In one pass over a file, it
// finds which of its patterns could match, by looking for a few bytes of
// each. Only those are then compared in full.
type patterns struct {
	pats  []*pattern
	users []user // of the pattern with the same index
	logic []*logical

	known   map[string]uint32 // while loading: patterns by their source
	finders map[int]*[2]finder
}

// user says which signatures use a pattern.
type user struct {
	body  []body
	logic []uint32 // indexes in logic
}

type body struct {
	name   uint32
	target int
}

func (s *patterns) intern(p *pattern, key string) uint32 {
	if i, ok := s.known[key]; ok {
		return i
	}
	if s.known == nil {
		s.known = map[string]uint32{}
	}
	i := uint32(len(s.pats))
	s.known[key] = i
	s.pats = append(s.pats, p)
	s.users = append(s.users, user{})
	return i
}

// applies reports whether signatures for target are for files of this kind.
func applies(target, kind int) bool { return target == targetAny || target == kind }

// finish builds the finders for each kind of file.
func (s *patterns) finish() {
	s.known = nil
	s.finders = map[int]*[2]finder{}
	var wg sync.WaitGroup
	for _, kind := range []int{targetAny, targetELF, targetText} {
		use := make([]bool, len(s.pats))
		for i, u := range s.users {
			for _, b := range u.body {
				use[i] = use[i] || applies(b.target, kind)
			}
			for _, l := range u.logic {
				use[i] = use[i] || applies(s.logic[l].target, kind)
			}
		}
		f := &[2]finder{}
		s.finders[kind] = f
		for i := range f {
			wg.Go(func() { f[i].build(s.pats, use, i == 1) })
		}
	}
	wg.Wait()
}

// addBody parses a line of an .ndb file, "name:target:offset:pattern
// [:lowest version[:highest version]]".
func (db *DB) addBody(line string) {
	f := strings.Split(line, ":")
	if len(f) < 4 || len(f) > 6 {
		db.stats.Skipped++
		return
	}
	if db.ignore.has(f[0], line) {
		return
	}
	for i, v := range f[4:] {
		n, err := strconv.Atoi(v)
		if err != nil || i == 0 && n > functionLevel || i == 1 && n < functionLevel {
			db.stats.Skipped++
			return
		}
	}
	target := 0
	if f[1] != "*" {
		n, err := strconv.Atoi(f[1])
		if err != nil {
			db.stats.Skipped++
			return
		}
		target = n
	}
	if !wanted(target) {
		db.stats.Other++
		return
	}
	p, err := parsePattern(f[3], f[2], false, false, false)
	if err != nil {
		db.stats.Skipped++
		return
	}
	i := db.pats.intern(p, f[2]+":"+f[3])
	u := &db.pats.users[i]
	u.body = append(u.body, body{db.names.add(f[0]), target})
	db.stats.Body++
}

// addLogical parses a line of an .ldb file.
func (db *DB) addLogical(line string) {
	f := split(line, ';', 3)
	if db.ignore.has(f[0], line) {
		return
	}
	l, err := parseLogical(f, db.pats.intern)
	switch {
	case errors.Is(err, errOther):
		db.stats.Other++
		return
	case err != nil:
		db.stats.Skipped++
		return
	}
	s := &db.pats
	l.name = db.names.add(f[0])
	id := uint32(len(s.logic))
	s.logic = append(s.logic, l)
	for _, sub := range l.subs {
		for _, p := range sub.pats {
			if u := &s.users[p]; len(u.logic) == 0 || u.logic[len(u.logic)-1] != id {
				u.logic = append(u.logic, id)
			}
		}
	}
	db.stats.Logical++
}

const finderBits = 22

// finder looks for the literals of many patterns at once: by four bytes of
// each, or two if it has no more.
type finder struct {
	fold   bool
	filter *[1 << (finderBits - 6)]uint64 // one bit for each hash of four bytes in use
	heads  []uint32                       // first entry of each bucket; one more marks the end
	refs   []ref
	pairs  map[uint16][]ref
	pair   [1 << 10]uint64 // one bit for each key of pairs
}

type ref struct {
	key        uint32
	more, mask uint32 // the bytes after key, as far as the literal has them
	pat        uint32
	back       uint32 // from these bytes to the start of the literal
}

func hash4(k uint32) uint32 { return k * 0x9e3779b1 >> (32 - finderBits) }

const bucketShift = finderBits - 16 // 65536 buckets

func (f *finder) build(pats []*pattern, use []bool, fold bool) {
	f.fold = fold
	load := map[uint32]int{}
	var refs []ref
	for i, p := range pats {
		if p.fold != fold || !use[i] {
			continue
		}
		lit := p.segs[p.best].lit
		if len(lit) < 4 {
			if f.pairs == nil {
				f.pairs = map[uint16][]ref{}
			}
			k := binary.LittleEndian.Uint16(lit)
			f.pairs[k] = append(f.pairs[k], ref{key: uint32(k), pat: uint32(i)})
			f.pair[k>>6] |= 1 << (k & 63)
			continue
		}
		// The rarest four bytes that not many others use already.
		var best ref
		top := -1 << 30
		for at := 0; at+4 <= len(lit) && at < 64; at++ {
			k := binary.LittleEndian.Uint32(lit[at:])
			if score := 4*rarity(lit[at:at+4]) - load[k]; score > top {
				top, best = score, ref{key: k, pat: uint32(i), back: uint32(at)}
			}
		}
		load[best.key]++
		for i, b := range lit[best.back+4 : min(int(best.back)+8, len(lit))] {
			best.more |= uint32(b) << (8 * i)
			best.mask |= 0xff << (8 * i)
		}
		refs = append(refs, best)
	}
	if len(refs) == 0 {
		return
	}
	f.filter = new([1 << (finderBits - 6)]uint64)
	f.heads = make([]uint32, 1<<(finderBits-bucketShift)+1)
	for _, r := range refs {
		h := hash4(r.key)
		f.filter[h>>6] |= 1 << (h & 63)
		f.heads[h>>bucketShift+1]++
	}
	for i := 1; i < len(f.heads); i++ {
		f.heads[i] += f.heads[i-1]
	}
	next := append([]uint32(nil), f.heads...)
	f.refs = make([]ref, len(refs))
	for _, r := range refs {
		b := hash4(r.key) >> bucketShift
		f.refs[next[b]] = r
		next[b]++
	}
}

// chunk is how much is looked at before the text is folded again and the
// clock is read.
const chunk = 64 << 10

// run calls hit for every pattern whose literal is in the data, once.
func (f *finder) run(c *content, pats []*pattern, seen []bool, hit func(pat uint32)) {
	if f.filter == nil && f.pairs == nil {
		return
	}
	data := c.data
	check := func(r *ref, at int) {
		if seen[r.pat] {
			return
		}
		p := pats[r.pat]
		lit := p.segs[p.best].lit
		at -= int(r.back)
		if at < 0 || len(data)-at < len(lit) {
			return
		}
		d := data[at : at+len(lit)]
		if !f.fold {
			if string(d) != string(lit) {
				return
			}
		} else {
			for i, v := range lit {
				if lower[d[i]] != v {
					return
				}
			}
		}
		hit(r.pat)
	}
	var folded []byte
	for from := 0; from < len(data) && !c.late(); from += chunk {
		// Seven bytes more, for those that begin in this chunk.
		d := data[from:min(from+chunk+7, len(data))]
		if f.fold {
			folded = append(folded[:0], d...)
			for i, b := range folded {
				folded[i] = lower[b]
			}
			d = folded
		}
		if filter := f.filter; filter != nil {
			for i := 0; i+4 <= len(d); i++ {
				k := binary.LittleEndian.Uint32(d[i:])
				h := hash4(k)
				if filter[h>>6%uint32(len(filter))]>>(h&63)&1 == 0 {
					continue
				}
				refs := f.refs[f.heads[h>>bucketShift]:f.heads[h>>bucketShift+1]]
				var next uint32
				if i+8 <= len(d) {
					next = binary.LittleEndian.Uint32(d[i+4:])
				} else {
					for j, b := range d[i+4:] {
						next |= uint32(b) << (8 * j)
					}
				}
				for j := range refs {
					if r := &refs[j]; r.key == k && next&r.mask == r.more {
						check(r, from+i)
					}
				}
			}
		}
		if f.pairs != nil {
			for i := 0; i+2 <= len(d); i++ {
				k := binary.LittleEndian.Uint16(d[i:])
				if f.pair[k>>6]>>(k&63)&1 == 0 {
					continue
				}
				refs := f.pairs[k]
				for j := range refs {
					check(&refs[j], from+i)
				}
			}
		}
	}
}

// content is a file being examined.
type content struct {
	data     []byte
	size     int // of the file; data can be shorter
	deadline time.Time
	expired  bool

	elfOnce bool
	elfInfo *elfInfo
}

func (c *content) elf() *elfInfo {
	if !c.elfOnce {
		c.elfOnce, c.elfInfo = true, parseELF(c.data)
	}
	return c.elfInfo
}

func (c *content) late() bool {
	if !c.expired {
		c.expired = time.Now().After(c.deadline)
	}
	return c.expired
}

type found struct{ count, last int }

// match calls hit for the signatures that match, of those for this kind of
// file, until it returns false.
func (s *patterns) match(c *content, kind int, hit func(name uint32) (more bool)) {
	if len(s.pats) == 0 || len(c.data) == 0 {
		return
	}
	seen := make([]bool, len(s.pats))
	var hits []uint32
	note := func(p uint32) {
		seen[p] = true
		hits = append(hits, p)
	}
	for i := range s.finders[kind] {
		s.finders[kind][i].run(c, s.pats, seen, note)
	}

	for _, p := range hits {
		here := -1
		for _, b := range s.users[p].body {
			if !applies(b.target, kind) {
				continue
			}
			if here < 0 {
				here, _ = s.pats[p].find(c, 1)
			}
			if here > 0 && !hit(b.name) {
				return
			}
		}
		if c.late() {
			return
		}
	}
	type key struct {
		pat     uint32
		limited bool
	}
	results := map[key]found{}
	tried := map[uint32]bool{}
	for _, p := range hits {
		for _, id := range s.users[p].logic {
			l := s.logic[id]
			if tried[id] || !applies(l.target, kind) {
				continue
			}
			tried[id] = true
			get := func(p uint32) found {
				if !seen[p] {
					return found{}
				}
				// Only results that are complete can be shared.
				if r, ok := results[key{p, false}]; ok {
					return r
				}
				if r, ok := results[key{p, true}]; ok && l.limit == 1 {
					return r
				}
				n, last := s.pats[p].find(c, l.limit)
				r := found{n, last}
				if n < l.limit {
					results[key{p, false}] = r
				} else if l.limit == 1 {
					results[key{p, true}] = r
				}
				return r
			}
			if l.matches(c, func(p uint32) bool { return seen[p] }, get) && !hit(l.name) {
				return
			}
			if c.late() {
				return
			}
		}
	}
}

func within(r *[2]int, n int) bool { return r == nil || r[0] <= n && n <= r[1] }

func (l *logical) matches(c *content, seen func(uint32) bool, get func(uint32) found) bool {
	if !within(l.size, len(c.data)) && !within(l.size, c.size) {
		return false
	}
	if l.entry != nil || l.sections != nil {
		x := c.elf()
		if x == nil || !within(l.entry, x.entry) || !within(l.sections, len(x.sections)) {
			return false
		}
	}
	if !l.expr.possible(func(id int) bool {
		s := &l.subs[id]
		for _, p := range s.pats {
			if seen(p) {
				return true
			}
		}
		return s.pats == nil
	}) {
		return false
	}
	// Parts can refer to each other, but not in circles.
	var counts [maxSubs]int
	var state [maxSubs]uint8 // 1 while being counted, 2 when done
	var count func(id int) int
	count = func(id int) int {
		if state[id] != 0 {
			return counts[id]
		}
		state[id] = 1
		n := 0
		switch s := &l.subs[id]; {
		case s.re != nil:
			if ok, _, _ := s.re.trigger.eval(count); ok {
				n = s.re.count(c, l.limit)
			}
		case s.cmp != nil:
			last := -1
			for _, p := range l.subs[s.cmp.ref].pats {
				if r := get(p); r.count > 0 {
					last = max(last, r.last)
				}
			}
			if last >= 0 && s.cmp.holds(c.data, last) {
				n = 1
			}
		default:
			for _, p := range s.pats {
				n += get(p).count
			}
		}
		counts[id], state[id] = n, 2
		return n
	}
	ok, _, _ := l.expr.eval(count)
	return ok
}

// ErrTimeout means that a file could not be compared with all signatures in
// the time allowed.
var ErrTimeout = errors.New("clamav: out of time, not all signatures were compared")

const (
	maxContentTime = 30 * time.Second
	maxText        = 20 << 20 // as in ClamAV
)

// MatchContent compares a file's contents with the body and logical
// signatures. Nil-safe, and safe for concurrent use.
func (db *DB) MatchContent(data []byte) (name string, ok bool, err error) {
	names, err := db.MatchAll(data, 1)
	if len(names) == 0 {
		return "", false, err
	}
	return names[0], true, nil
}

// MatchAll is like MatchContent, and returns up to max signatures. An error
// means that there may be more.
func (db *DB) MatchAll(data []byte, max int) (names []string, err error) {
	if db == nil || db.stats.Body+db.stats.Logical == 0 {
		return nil, nil
	}
	c := &content{data: data, size: len(data), deadline: time.Now().Add(maxContentTime)}
	try := func(c *content, kind int) (done bool) {
		db.pats.match(c, kind, func(n uint32) bool {
			if name := db.names.get(n); !slices.Contains(names, name) {
				names = append(names, name)
			}
			return len(names) < max
		})
		if c.expired && len(names) < max {
			err = ErrTimeout
		}
		return len(names) >= max || c.expired
	}
	switch {
	case len(data) >= 4 && string(data[:4]) == "\x7fELF":
		try(c, targetELF)
	case isText(data):
		// Signatures for text expect it normalized.
		if try(c, targetAny) || len(data) > maxText {
			break
		}
		buf := textBufs.Get().(*[]byte)
		*buf = normalize((*buf)[:0], data)
		try(&content{data: *buf, size: len(data), deadline: c.deadline}, targetText)
		if cap(*buf) <= 1<<20 {
			textBufs.Put(buf)
		}
	default:
		try(c, targetAny)
	}
	return names, err
}

var textBufs = sync.Pool{New: func() any { return new([]byte) }}

// isText looks at the start of a file for bytes that no text has. A few of
// them must not hide a script, so like in ClamAV they are only decisive where
// they cannot be part of UTF-16 either, and never in a file that begins with #!.
func isText(data []byte) bool {
	if len(data) == 0 || bytes.HasPrefix(data, []byte("#!")) {
		return len(data) > 0
	}
	data = data[:min(len(data), 4096)]
	return !slices.ContainsFunc(data, notText) || isUTF16(data)
}

func notText(b byte) bool {
	return b < 0x20 && (b < 7 || b > 13) && b != 0x1b || b == 0x7f
}

func isUTF16(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	high, low := 0, 1 // big endian, unless it says otherwise
	little := data[0] == 0xff && data[1] == 0xfe
	marked := little || data[0] == 0xfe && data[1] == 0xff
	if little {
		high, low = 1, 0
	}
	bad := 0
	for i := 2; i+1 < len(data); i += 2 {
		h, l := data[i+high], data[i+low]
		if h == 0xff && l == 0xfe {
			return false
		}
		if h == 0 && notText(l) {
			if !marked {
				return false
			}
			bad++
		}
	}
	return bad < max(len(data)/2, 1)
}

// normalize is how ClamAV simplifies text before it looks for signatures:
// lower case, a single space for any white space, and only ASCII.
func normalize(to, data []byte) []byte {
	space := false
	for _, b := range data {
		switch {
		case b == ' ' || b >= '\t' && b <= '\r':
			if !space {
				to = append(to, ' ')
			}
			space = true
		case b > ' ' && b < 0x80:
			to = append(to, lower[b])
			space = false
		}
	}
	return to
}
