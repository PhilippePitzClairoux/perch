package dnsnames

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/perch/perch/internal/event"
)

var t0 = time.Now()

func message(t *testing.T, id uint16, name string, typ dnsmessage.Type, response, tc bool, answers ...dnsmessage.ResourceBody) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(name + ".")
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, Response: response, Truncated: tc},
		Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
	for _, a := range answers {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}, Body: a})
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func packet(pid uint32, comm string, kind PacketKind, server string, data []byte, ms int) *Packet {
	p := &Packet{Header: event.Header{PID: pid, TID: pid, Comm: comm, Time: t0.Add(time.Duration(ms) * time.Millisecond)},
		Kind: kind, Data: data, Protocol: "udp"}
	if server != "" {
		p.Server = netip.MustParseAddr(server)
	}
	return p
}

func push(tr *Tracker, ps ...event.Event) (out []*event.DNS) {
	for _, p := range ps {
		for _, e := range tr.Push(p, p.Hdr().Time) {
			if d, ok := e.(*event.DNS); ok {
				out = append(out, d)
			}
		}
	}
	return
}

func TestTracker(t *testing.T) {
	a := &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
	q := func(id uint16, name string) []byte { return message(t, id, name, dnsmessage.TypeA, false, false) }
	r := func(id uint16, name string) []byte { return message(t, id, name, dnsmessage.TypeA, true, false, a) }

	t.Run("question and answer", func(t *testing.T) {
		tr := NewTracker()
		es := push(tr, packet(1, "curl", Sent, "8.8.8.8", q(7, "Example.com"), 0),
			packet(2, "wget", Received, "8.8.8.8", message(t, 9, "other.org", dnsmessage.TypeTXT, true, false, &dnsmessage.TXTResource{TXT: []string{"a\x1b[1m", "b"}}), 1),
			packet(1, "curl", Received, "8.8.8.8", r(7, "example.com"), 12), packet(1, "curl", Received, "8.8.8.8", r(7, "example.com"), 13))
		if len(es) != 2 {
			t.Fatalf("got %d events: %v", len(es), es)
		}
		if e := es[0]; e.Query != "other.org" || e.Answers[0].Data != `a\027[1mb` {
			t.Errorf("answer without a question: %+v", e)
		}
		if e := es[1]; e.PID != 1 || e.Query != "example.com" || e.Status != "NOERROR" || e.Answers[0].Data != "192.0.2.1" || e.DurationMS != 12 || e.Type != event.TypeDNS {
			t.Errorf("got %+v", e)
		}
		if !tr.Known(7, "example.com") || tr.Known(8, "example.com") {
			t.Error("Known is wrong")
		}
	})
	t.Run("tcp after a truncated reply", func(t *testing.T) {
		tcp := func(p *Packet, prefix bool) *Packet {
			p.Protocol = "tcp"
			if prefix {
				p.Data = append(binary.BigEndian.AppendUint16(nil, uint16(len(p.Data))), p.Data...)
			}
			return p
		}
		for _, id := range []uint16{7, 8} { // dig takes a new one
			prefix := id == 7
			es := push(NewTracker(), packet(1, "dig", Sent, "8.8.8.8", q(7, "a.com"), 0),
				packet(1, "dig", Received, "8.8.8.8", message(t, 7, "a.com", dnsmessage.TypeA, true, true), 1),
				tcp(packet(1, "dig", Sent, "8.8.8.8", q(id, "a.com"), 2), prefix), tcp(packet(1, "dig", Received, "8.8.8.8", r(id, "a.com"), 3), prefix),
				&event.Exit{Header: event.Header{PID: 1, Time: t0}})
			if len(es) != 1 || es[0].Protocol != "tcp" || len(es[0].Answers) != 1 {
				t.Errorf("prefix %v: got %v", prefix, es)
			}
		}
	})
	t.Run("local resolver", func(t *testing.T) {
		es := push(NewTracker(), packet(1, "curl", Sent, "127.0.0.53", q(1, "a.com"), 0),
			packet(3, "curl", Sent, "127.0.0.53", q(5, "a.com"), 0),
			packet(2, "systemd-resolve", Sent, "9.9.9.9", q(2, "a.com"), 1), packet(2, "systemd-resolve", Received, "9.9.9.9", r(2, "a.com"), 2),
			packet(1, "curl", Received, "127.0.0.53", r(1, "a.com"), 3), packet(3, "curl", Received, "127.0.0.53", r(5, "a.com"), 3))
		if len(es) != 3 || !strings.HasPrefix(es[0].AskedBy, "curl(") || es[1].AskedBy+es[2].AskedBy != "" {
			t.Errorf("got %v", es)
		}
		// Two programs that ask the same remote server have nothing to do with each other.
		es = push(NewTracker(), packet(1, "curl", Sent, "8.8.8.8", q(1, "a.com"), 0), packet(2, "wget", Sent, "9.9.9.9", q(2, "a.com"), 0),
			packet(2, "wget", Received, "9.9.9.9", r(2, "a.com"), 1))
		if len(es) != 1 || es[0].AskedBy != "" {
			t.Errorf("unrelated: %v", es)
		}
	})
	t.Run("getaddrinfo", func(t *testing.T) {
		done := packet(1, "ssh", Resolved, "", nil, 5)
		done.Addrs = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
		es := push(NewTracker(), packet(1, "ssh", Lookup, "", []byte("a.com"), 0),
			packet(2, "systemd-resolve", Sent, "9.9.9.9", q(2, "a.com"), 1), packet(2, "systemd-resolve", Received, "9.9.9.9", r(2, "a.com"), 2), done)
		if len(es) != 2 || es[0].AskedBy != "ssh(1)" || es[1].RecordType != event.AnyAddress || len(es[1].Answers) != 2 {
			t.Errorf("got %v", es)
		}
		// Its own DNS messages say more.
		es = push(NewTracker(), packet(1, "ssh", Lookup, "", []byte("a.com"), 0), packet(1, "ssh", Sent, "9.9.9.9", q(2, "a.com"), 1),
			packet(1, "ssh", Received, "9.9.9.9", r(2, "a.com"), 2), done)
		if len(es) != 1 || es[0].Protocol != "udp" {
			t.Errorf("reported twice: %v", es)
		}
		for _, n := range []string{"127.0.0.1", "::1", "fe80::1%eth0", "localhost", ""} {
			if es := push(NewTracker(), packet(1, "ssh", Lookup, "", []byte(n), 0), done); len(es) != 0 {
				t.Errorf("%q: %v", n, es)
			}
		}
	})
	t.Run("no answer", func(t *testing.T) {
		tr := NewTracker()
		push(tr, packet(1, "curl", Sent, "8.8.8.8", q(7, "a.com"), 0), packet(2, "wget", Sent, "8.8.8.8", q(8, "b.com"), 0))
		es := push(tr, &event.Exit{Header: event.Header{PID: 1, Time: t0}})
		if len(es) != 1 || es[0].Status != event.NoAnswer {
			t.Errorf("on exit: %v", es)
		}
		if out := tr.Expire(t0.Add(answerWait / 2)); len(out) != 0 {
			t.Errorf("too early: %v", out)
		}
		if out := tr.Expire(t0.Add(answerWait)); len(out) != 1 || !tr.Next().IsZero() {
			t.Errorf("after the wait: %v", out)
		}
	})
	t.Run("repeats", func(t *testing.T) {
		tr, n := NewTracker(), 0
		var last *event.DNS
		for i := range 130 { // one a second
			for _, e := range push(tr, packet(1, "app", Sent, "8.8.8.8", q(uint16(i), "a.com"), i*1000), packet(1, "app", Received, "8.8.8.8", r(uint16(i), "a.com"), i*1000+1)) {
				n, last = n+1, e
			}
		}
		if n != 3 || last.Repeats != 59 {
			t.Errorf("%d events, last %+v", n, last)
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("\x00\x01\x80\x00\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x01\x00\x02\x01x"))
	f.Fuzz(func(t *testing.T, b []byte) { Parse(b); parse(&Packet{Data: b, Protocol: "tcp"}) })
}
