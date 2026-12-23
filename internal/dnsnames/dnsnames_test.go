package dnsnames

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/perch/perch/internal/event"
)

func response(t *testing.T, build func(b *dnsmessage.Builder), q string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(q), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	build(&b)
	m, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func hdr(name string, ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: ttl}
}

func TestTable(t *testing.T) {
	now := time.Now()
	tb := NewTable()
	tb.Add(response(t, func(b *dnsmessage.Builder) {
		b.CNAMEResource(hdr("Pool.Example.", 60), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("edge.cdn.")})
		b.AResource(hdr("edge.cdn.", 60), dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
		b.AAAAResource(hdr("edge.cdn.", 60), dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()})
	}, "pool.example."), now)
	for _, a := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1"} {
		got := tb.Names(netip.MustParseAddr(a), now)
		if !slices.Contains(got, "pool.example") || !slices.Contains(got, "edge.cdn") {
			t.Errorf("%s: %v", a, got)
		}
	}
	a := netip.MustParseAddr("192.0.2.1")
	if n := tb.Names(a, now.Add(linger)); len(n) == 0 {
		t.Error("name forgotten too early")
	}
	if n := tb.Names(a, now.Add(linger+2*time.Minute)); len(n) != 0 {
		t.Errorf("expired names returned: %v", n)
	}
	// Hostile input: alias loop, garbage, truncation.
	loop := response(t, func(b *dnsmessage.Builder) {
		b.CNAMEResource(hdr("a.", 1), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("b.")})
		b.CNAMEResource(hdr("b.", 1), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("a.")})
		b.AResource(hdr("a.", 1), dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}})
	}, "a.")
	for i := range loop {
		tb.Add(loop[:i], now)
	}
	tb.Add(loop, now)
	for i := range maxAddrs + 100 {
		tb.put(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), "x", now.Add(time.Hour), now)
	}
	if len(tb.addrs) > maxAddrs {
		t.Errorf("table grew to %d", len(tb.addrs))
	}
}

func TestFilter(t *testing.T) {
	vm, err := bpf.NewVM(filter)
	if err != nil {
		t.Fatal(err)
	}
	v4 := func(proto byte, frag uint16, sport uint16) []byte {
		p := make([]byte, 40)
		p[0], p[9], p[6], p[7] = 0x46, proto, byte(frag>>8), byte(frag) // 24-byte header
		p[24], p[25] = byte(sport>>8), byte(sport)
		return p
	}
	v6 := func(proto byte, sport uint16) []byte {
		p := make([]byte, 60)
		p[0], p[6], p[40], p[41] = 0x60, proto, byte(sport>>8), byte(sport)
		return p
	}
	for i, c := range []struct {
		pkt  []byte
		want bool
	}{
		{v4(17, 0x4000, 53), true}, {v4(17, 0, 54), false}, {v4(6, 0, 53), false}, {v4(17, 1, 53), false},
		{v6(17, 53), true}, {v6(17, 5353), false}, {v6(6, 53), false}, {make([]byte, 60), false},
	} {
		n, err := vm.Run(c.pkt)
		if err != nil || (n > 0) != c.want {
			t.Errorf("case %d: n=%d err=%v want %v", i, n, err, c.want)
		}
	}
}

// TestSniffer needs root: it answers a query from 127.0.0.1:53-like source
// and checks that the name is known as soon as the client has its answer.
func TestSniffer(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	s, err := Open(NewTable())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := net.ListenPacket("udp4", "127.53.53.53:53")
	if err != nil {
		t.Skip(err)
	}
	defer srv.Close()
	cl, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	buf := make([]byte, 1500)
	for i := range 200 {
		addr, name := [4]byte{198, 51, 100, byte(i)}, fmt.Sprintf("h%d.test", i)
		srv.WriteTo(response(t, func(b *dnsmessage.Builder) {
			b.AResource(hdr(name+".", 1), dnsmessage.AResource{A: addr})
		}, name+"."), cl.LocalAddr())
		if _, _, err := cl.ReadFrom(buf); err != nil {
			t.Fatal(err)
		}
		if got := s.Names(netip.AddrFrom4(addr)); len(got) != 1 || got[0] != name {
			t.Fatalf("%d: %v", i, got)
		}
	}
}

func TestLearn(t *testing.T) {
	now, tb := time.Now(), NewTable()
	learn := func(name string, ttl uint32) {
		tb.Learn(&event.DNS{Query: name, Answers: []event.DNSRecord{{Type: "CNAME", Data: "edge.cdn"},
			{Type: "A", Data: "192.0.2.1", TTL: ttl}, {Type: "AAAA", Data: "2001:db8::1", TTL: ttl}, {Type: "TXT", Data: "192.0.2.2"}}}, now)
	}
	learn("a.example", 7200)
	learn("b.example", 0)
	for _, a := range []string{"192.0.2.1", "2001:db8::1"} {
		if got := tb.Names(netip.MustParseAddr(a), now); !slices.Equal(got, []string{"b.example", "a.example"}) {
			t.Errorf("%s: %v", a, got)
		}
	}
	if got := tb.Names(netip.MustParseAddr("192.0.2.2"), now); got != nil {
		t.Errorf("name from a TXT record: %v", got)
	}
	learn("a.example", 0) // now the latest, but not forgotten earlier
	if got := tb.Names(netip.MustParseAddr("192.0.2.1"), now.Add(2*time.Hour)); !slices.Equal(got, []string{"a.example"}) {
		t.Errorf("after two hours: %v", got)
	}
}
