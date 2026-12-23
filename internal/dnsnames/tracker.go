package dnsnames

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/event"
)

// PacketKind says what a Packet is.
type PacketKind int

const (
	Sent     PacketKind = iota // a DNS message to a server
	Received                   // a DNS message from a server
	Lookup                     // getaddrinfo was called; Data is the name
	Resolved                   // it returned; see Addrs and Status
)

// Packet is one step of a DNS lookup by a process, as the kernel reports it.
type Packet struct {
	event.Header
	Kind     PacketKind
	Server   netip.Addr
	Protocol string
	Data     []byte
	Addrs    []netip.Addr
	Status   int32 // of getaddrinfo
}

func (p *Packet) String() string { return fmt.Sprintf("DNS packet kind=%d", p.Kind) }

const (
	answerWait = 10 * time.Second
	lookupWait = time.Minute
	repeatWait = time.Minute
	maxPending = 4096
	maxRepeats = 256 // remembered per process
)

// Tracker joins the steps of DNS lookups into events. Only Known may be called
// from another goroutine.
type Tracker struct {
	pending map[question]*open
	lookups map[uint32]*open           // running getaddrinfo calls, by thread
	repeats map[uint32]map[string]*rep // by process
	next    time.Time                  // when to look for expired ones

	local   map[netip.Addr]bool // addresses of this host
	localAt time.Time

	mu    sync.Mutex
	known map[asked]time.Time // questions processes sent
}

type question struct {
	pid   uint32
	id    uint16
	query string
	typ   string
}

type asked struct {
	id    uint16
	query string
}

// open is a lookup without a result.
type open struct {
	ev    *event.DNS
	until time.Time
	sent  bool // for getaddrinfo: its thread sent DNS messages
}

type rep struct {
	at time.Time
	n  int
}

func NewTracker() *Tracker {
	return &Tracker{pending: map[question]*open{}, lookups: map[uint32]*open{},
		repeats: map[uint32]map[string]*rep{}, known: map[asked]time.Time{}}
}

// Known reports whether a process asked the question of a response recently.
func (t *Tracker) Known(id uint16, query string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.known[asked{id, query}]
	return ok
}

func (t *Tracker) learn(id uint16, query string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.known) >= 4*maxPending {
		clear(t.known)
	}
	t.known[asked{id, query}] = now
}

// Next is the time by which Expire should be called; zero if it need not be.
func (t *Tracker) Next() time.Time {
	if len(t.pending)+len(t.lookups) == 0 {
		return time.Time{}
	}
	return t.next
}

// Push takes the next event of any kind and returns those to report.
func (t *Tracker) Push(ev event.Event, now time.Time) []event.Event {
	switch p := ev.(type) {
	case *event.Exit:
		return append(t.exit(p.PID, now), ev)
	case *Packet:
		var e *event.DNS
		switch p.Kind {
		case Sent:
			e = t.sent(p, now)
		case Received:
			e = t.received(p, now)
		case Lookup:
			e = t.lookup(p, now)
		case Resolved:
			e = t.resolved(p, now)
		}
		if e == nil {
			return nil
		}
		return []event.Event{e}
	}
	return []event.Event{ev}
}

// parse decodes a message, which over TCP starts with its length, unless the
// program read or wrote that separately.
func parse(p *Packet) (e *event.DNS, response, truncated, ok bool) {
	whole, rest := p.Data, []byte(nil)
	if p.Protocol == "tcp" && len(whole) > 2 {
		rest = whole[2:]
		if int(binary.BigEndian.Uint16(whole)) == len(rest) {
			whole, rest = rest, whole
		}
	}
	e, response, truncated, ok = Parse(whole)
	if !ok { // cut off, or several messages at once
		e, response, truncated, ok = Parse(rest)
	}
	if ok {
		e.Header, e.Server, e.Protocol = p.Header, p.Server, p.Protocol
		e.Type = event.TypeDNS
	}
	return
}

func (t *Tracker) sent(p *Packet, now time.Time) *event.DNS {
	e, response, _, ok := parse(p)
	if !ok || response {
		return nil
	}
	t.learn(e.ID, e.Query, now)
	if l := t.lookups[p.TID]; l != nil {
		l.sent = true
	}
	k := question{p.PID, e.ID, e.Query, e.RecordType}
	if o := t.pending[k]; o != nil { // sent again
		o.ev.Server, o.ev.Protocol = e.Server, e.Protocol
		return nil
	}
	if p.Protocol == "tcp" { // perhaps because the reply over UDP was cut off
		for k, o := range t.pending {
			if k.pid == p.PID && k.query == e.Query && k.typ == e.RecordType && o.ev.Status != "" {
				delete(t.pending, k)
			}
		}
	}
	e.AskedBy = t.askedBy(e, now)
	if len(t.pending) >= maxPending {
		e.Status = event.NoAnswer
		return t.report(e, now)
	}
	t.pending[k] = &open{ev: e, until: now.Add(answerWait)}
	t.schedule(now.Add(answerWait))
	return nil
}

func (t *Tracker) received(p *Packet, now time.Time) *event.DNS {
	e, response, truncated, ok := parse(p)
	if !ok || !response {
		return nil
	}
	k := question{p.PID, e.ID, e.Query, e.RecordType}
	o := t.pending[k]
	if o == nil {
		// Read a second time, or the question was not seen.
		if t.Known(e.ID, e.Query) {
			return nil
		}
		t.learn(e.ID, e.Query, now)
		return t.report(e, now)
	}
	delete(t.pending, k)
	if truncated && p.Protocol == "udp" {
		// The program asks again over TCP. Keep what there is until then.
		o.ev.Status, o.ev.Answers = e.Status, e.Answers
		t.pending[k] = o
		return nil
	}
	q := o.ev
	q.Status, q.Answers = e.Status, e.Answers
	if p.Server.IsValid() {
		q.Server = p.Server
	}
	q.DurationMS = millis(p.Time.Sub(q.Time))
	return t.report(q, now)
}

func millis(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func (t *Tracker) lookup(p *Packet, now time.Time) *event.DNS {
	delete(t.lookups, p.TID)
	n := strings.ToLower(strings.TrimSuffix(printable(string(p.Data)), "."))
	bare, _, _ := strings.Cut(n, "%") // an IPv6 address with its interface
	if _, err := netip.ParseAddr(bare); err == nil || n == "" || n == "localhost" || len(t.lookups) >= maxPending {
		return nil
	}
	e := &event.DNS{Header: p.Header, Query: n, RecordType: event.AnyAddress, Protocol: "getaddrinfo"}
	e.Type = event.TypeDNS
	t.lookups[p.TID] = &open{ev: e, until: now.Add(lookupWait)}
	t.schedule(now.Add(lookupWait))
	return nil
}

// eaiStatus translates the errors of getaddrinfo.
var eaiStatus = map[int32]string{0: event.NoError, -2: event.NXDomain, -3: "SERVFAIL", -5: event.NoError}

func (t *Tracker) resolved(p *Packet, now time.Time) *event.DNS {
	l := t.lookups[p.TID]
	delete(t.lookups, p.TID)
	if l == nil || l.sent { // the messages it sent are reported instead
		return nil
	}
	e, seen := l.ev, map[netip.Addr]bool{}
	for _, a := range p.Addrs { // repeated for each socket type
		if a = a.Unmap(); seen[a] {
			continue
		}
		seen[a] = true
		typ := "AAAA"
		if a.Is4() {
			typ = "A"
		}
		e.Answers = append(e.Answers, event.DNSRecord{Type: typ, Data: a.String()})
	}
	e.Status = eaiStatus[p.Status]
	if e.Status == "" {
		e.Status = "FAILED"
	}
	e.DurationMS = millis(p.Time.Sub(e.Time))
	return t.report(e, now)
}

// localServices are the programs the C library may ask by other means than DNS.
var localServices = map[string]bool{"systemd-resolve": true, "nscd": true, "sssd_nss": true, "sssd_be": true}

// askedBy finds the open lookup of another process that made this one ask.
func (t *Tracker) askedBy(e *event.DNS, now time.Time) string {
	for k, o := range t.pending {
		if k.query == e.Query && k.typ == e.RecordType && k.pid != e.PID &&
			o.ev.Server != e.Server && t.isLocal(o.ev.Server, now) {
			return asker(o.ev)
		}
	}
	if localServices[e.Comm] {
		for _, o := range t.lookups {
			if o.ev.Query == e.Query && !o.sent && o.ev.PID != e.PID {
				return asker(o.ev)
			}
		}
	}
	return ""
}

func asker(e *event.DNS) string {
	if e.AskedBy != "" {
		return e.AskedBy
	}
	return fmt.Sprintf("%s(%d)", e.Comm, e.PID)
}

func (t *Tracker) isLocal(a netip.Addr, now time.Time) bool {
	if a.IsLoopback() {
		return true
	}
	if t.local == nil || now.Sub(t.localAt) > time.Minute {
		t.local, t.localAt = map[netip.Addr]bool{}, now
		addrs, _ := net.InterfaceAddrs()
		for _, i := range addrs {
			if n, ok := i.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					t.local[ip.Unmap()] = true
				}
			}
		}
	}
	return t.local[a]
}

// report returns e, or nil if it only repeats a recent one.
func (t *Tracker) report(e *event.DNS, now time.Time) *event.DNS {
	seen := t.repeats[e.PID]
	if seen == nil {
		seen = map[string]*rep{}
		t.repeats[e.PID] = seen
		t.schedule(now.Add(repeatWait))
	}
	// Servers rotate the order of addresses, and the TTL counts down.
	vals := e.Values()
	slices.Sort(vals)
	key := strings.Join(append(vals, e.Query, e.RecordType, e.Status, e.AskedBy), "\x00")
	r := seen[key]
	if r != nil && now.Sub(r.at) < repeatWait {
		r.n++
		return nil
	}
	if r != nil {
		e.Repeats = r.n
	} else if len(seen) >= maxRepeats {
		clear(seen)
	}
	seen[key] = &rep{at: now}
	return e
}

func (t *Tracker) unanswered(o *open, now time.Time) []event.Event {
	if o.ev.Status == "" {
		o.ev.Status = event.NoAnswer
	}
	if e := t.report(o.ev, now); e != nil {
		return []event.Event{e}
	}
	return nil
}

// exit reports what a process that is gone still waited for.
func (t *Tracker) exit(pid uint32, now time.Time) (out []event.Event) {
	for k, o := range t.pending {
		if k.pid == pid {
			delete(t.pending, k)
			out = append(out, t.unanswered(o, now)...)
		}
	}
	for tid, o := range t.lookups {
		if o.ev.PID == pid {
			delete(t.lookups, tid)
			if !o.sent {
				out = append(out, t.unanswered(o, now)...)
			}
		}
	}
	delete(t.repeats, pid)
	return out
}

func (t *Tracker) schedule(at time.Time) {
	if t.next.IsZero() || at.Before(t.next) {
		t.next = at
	}
}

// Expire returns the lookups that were not answered in time.
func (t *Tracker) Expire(now time.Time) (out []event.Event) {
	if t.next.IsZero() || now.Before(t.next) {
		return nil
	}
	t.next = time.Time{}
	for k, o := range t.pending {
		if !now.Before(o.until) {
			delete(t.pending, k)
			out = append(out, t.unanswered(o, now)...)
			continue
		}
		t.schedule(o.until)
	}
	for tid, o := range t.lookups {
		if !now.Before(o.until) {
			delete(t.lookups, tid)
			if !o.sent {
				out = append(out, t.unanswered(o, now)...)
			}
			continue
		}
		t.schedule(o.until)
	}
	for pid, seen := range t.repeats {
		for k, r := range seen {
			if now.Sub(r.at) >= 2*repeatWait {
				delete(seen, k)
			}
		}
		if len(seen) == 0 {
			delete(t.repeats, pid)
		}
	}
	if len(t.repeats) > 0 {
		t.schedule(now.Add(repeatWait))
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, at := range t.known {
		if now.Sub(at) > 2*answerWait {
			delete(t.known, k)
		}
	}
	return out
}
