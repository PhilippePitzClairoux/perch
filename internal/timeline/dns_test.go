package timeline

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

func TestDNSAPI(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	add := func(pid uint32, prog, query, status, askedBy string, repeats int, answers ...event.DNSRecord) {
		s.AppendEvent(&event.DNS{Header: event.Header{Type: event.TypeDNS, PID: pid, Comm: "thread", Time: time.Now()}, Program: prog,
			Query: query, RecordType: "A", Status: status, AskedBy: askedBy, Repeats: repeats, Answers: answers,
			Server: netip.MustParseAddr("127.0.0.53"), Protocol: "udp"})
	}
	a := event.DNSRecord{Type: "A", Data: "192.0.2.1", TTL: 60}
	add(1, "curl", "a.com", "NOERROR", "", 0, a)
	add(2, "firefox", "a.com", "NOERROR", "", 4, a)
	add(3, "systemd-resolved", "a.com", "NOERROR", "curl(1)", 0, a)
	add(1, "curl", "missing.example", "NXDOMAIN", "", 0)
	add(1, "curl", "v4only.example", "NOERROR", "", 0)
	s.AppendEvent(&event.Fork{Header: event.Header{Type: event.TypeFork, PID: 9, Time: time.Now()}})

	srv := NewServer(s, "127.0.0.1:0", Options{DNS: true})
	get := func(q string) (res struct {
		Enabled bool
		Matched int
		Records []Record
		Names   []DNSName
	}) {
		w := httptest.NewRecorder()
		srv.handleDNS(w, httptest.NewRequest("GET", "/api/dns?"+q, nil))
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("%s: %v: %s", q, err, w.Body)
		}
		return
	}
	for q, want := range map[string]int{"": 4, "relayed=1": 5, "result=failed": 1, "result=answered": 2, "pid=2": 1, "q=firefox": 1, "q=192.0.2.1": 2, "kind=alert&type=fork": 4} {
		if r := get(q); r.Matched != want || len(r.Records) != want || !r.Enabled {
			t.Errorf("%q: matched %d, want %d", q, r.Matched, want)
		}
	}
	names := get("view=names").Names
	if len(names) != 3 {
		t.Fatalf("names: %+v", names)
	}
	if n := names[2]; n.Name != "a.com" || n.Lookups != 6 || n.Failed != 0 || len(n.Programs) != 2 {
		t.Errorf("a.com: %+v", n)
	}
	if n := names[1]; n.Name != "missing.example" || n.Failed != 1 {
		t.Errorf("missing.example: %+v", n)
	}
}
