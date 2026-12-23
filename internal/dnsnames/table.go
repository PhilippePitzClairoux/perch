// Package dnsnames learns which host names remote addresses were resolved
// from. Unlike a reverse lookup, that yields the name a program actually asked
// for, and needs no DNS request.
//
// There are two sources: the lookups of processes (Tracker), and the DNS
// responses over UDP on any interface (Sniffer), which include those to virtual
// machines. Names that a program resolves over DoH/DoT by itself, or before the
// monitor started, are unknown.
package dnsnames

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/perch/perch/internal/event"
)

const (
	maxAddrs = 16384
	maxNames = 16 // per address
	// linger keeps a name past its TTL: programs connect to addresses they
	// resolved a while ago.
	linger = time.Hour
	maxTTL = 24 * time.Hour
)

type nameEntry struct {
	name    string
	expires time.Time
}

// Table maps addresses to the names that resolved to them.
type Table struct {
	mu    sync.Mutex
	addrs map[netip.Addr][]nameEntry
}

func NewTable() *Table { return &Table{addrs: map[netip.Addr][]nameEntry{}} }

// Names returns the names a resolved to, most recent first.
func (t *Table) Names(a netip.Addr, now time.Time) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for _, e := range t.addrs[a.Unmap()] {
		if now.Before(e.expires) {
			out = append(out, e.name)
		}
	}
	return out
}

// Add records the address answers of a DNS response. Every name on the CNAME
// chain leading to an address is recorded for it.
func (t *Table) Add(msg []byte, now time.Time) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return
	}
	type answer struct {
		owner string
		addr  netip.Addr
		ttl   uint32
	}
	var answers []answer
	alias := map[string]string{} // canonical name -> the name pointing at it
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break // end of the section, or truncated: keep what was read
		}
		owner := normalize(rh.Name)
		switch rh.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return
			}
			answers = append(answers, answer{owner, netip.AddrFrom4(r.A), rh.TTL})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return
			}
			answers = append(answers, answer{owner, netip.AddrFrom16(r.AAAA).Unmap(), rh.TTL})
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return
			}
			alias[normalize(r.CNAME)] = owner
		default:
			if p.SkipAnswer() != nil {
				return
			}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, a := range answers {
		exp := now.Add(min(time.Duration(a.ttl)*time.Second, maxTTL) + linger)
		name := a.owner
		for range maxNames { // bounded, as aliases may form a loop
			t.put(a.addr, name, exp, now)
			next, ok := alias[name]
			if !ok {
				break
			}
			name = next
		}
	}
}

// Learn records the addresses that a process got for a name.
func (t *Table) Learn(e *event.DNS, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range e.Answers {
		if r.Type != "A" && r.Type != "AAAA" {
			continue
		}
		if a, err := netip.ParseAddr(r.Data); err == nil {
			t.put(a.Unmap(), e.Query, now.Add(min(time.Duration(r.TTL)*time.Second, maxTTL)+linger), now)
		}
	}
}

func (t *Table) put(a netip.Addr, name string, exp, now time.Time) {
	if name == "" {
		return
	}
	es, known := t.addrs[a]
	if !known && len(t.addrs) >= maxAddrs {
		t.evict(now)
	}
	for _, e := range es {
		if e.name == name && e.expires.After(exp) { // getaddrinfo tells no TTL
			exp = e.expires
		}
	}
	es = slices.DeleteFunc(es, func(e nameEntry) bool { return e.name == name || !now.Before(e.expires) })
	es = slices.Insert(es, 0, nameEntry{name, exp})
	t.addrs[a] = es[:min(len(es), maxNames)]
}

// evict drops expired addresses, or arbitrary ones if that frees too little.
func (t *Table) evict(now time.Time) {
	for a, es := range t.addrs {
		if !slices.ContainsFunc(es, func(e nameEntry) bool { return now.Before(e.expires) }) {
			delete(t.addrs, a)
		}
	}
	for a := range t.addrs {
		if len(t.addrs) < maxAddrs*3/4 {
			break
		}
		delete(t.addrs, a)
	}
}

func normalize(n dnsmessage.Name) string {
	return strings.ToLower(strings.TrimSuffix(n.String(), "."))
}

// payload returns the DNS message in an IP packet that passed the filter.
func payload(pkt []byte) []byte {
	var udp int
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		udp = int(pkt[0]&0xf) * 4
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		udp = 40
	default:
		return nil
	}
	if len(pkt) < udp+8 {
		return nil
	}
	return pkt[udp+8:]
}
