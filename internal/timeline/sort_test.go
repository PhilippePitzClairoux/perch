package timeline

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

// TestSort compares the order of the database with that of the memory.
func TestSort(t *testing.T) {
	for _, dir := range []string{t.TempDir(), ""} {
		s, err := New(Config{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for i, r := range []Record{
			{Kind: KindEvent, Type: "exec", PID: 30, Comm: "ssh", Summary: "b"},
			{Kind: KindAlert, Type: "Z_RULE", Severity: "low", PID: 4, Comm: "Bash", Summary: "a"},
			{Kind: KindAlert, Type: "A_RULE", Severity: "critical", Summary: "c"},
			{Kind: KindAlert, Type: "M_RULE", Severity: "medium", PID: 100, Comm: "sshd", Summary: "D"},
		} {
			r.Time = time.Now().Add(time.Duration(i) * time.Second)
			s.append(r)
		}
		srv := NewServer(s, "127.0.0.1:0", Options{})
		for q, want := range map[string]string{
			"": "4321", "order=asc": "1234", "sort=nonsense;DROP": "4321",
			"sort=severity&order=desc": "3421", "sort=severity&order=asc": "2431",
			"sort=pid&order=asc": "2143", "sort=pid&order=desc": "4123",
			"sort=comm&order=asc": "2143", "sort=comm&order=desc": "4123",
			"sort=type&order=asc": "3142", "sort=summary&order=desc": "4312", "sort=kind&order=asc": "4321",
			"sort=pid&order=asc&limit=2&offset=1": "14",
			"comm=ssh":                            "1", "comm=SSH*": "41", "comm=*s*": "421", "comm=s_h": "", "comm=*": "4321",
		} {
			w := httptest.NewRecorder()
			srv.handleEvents(w, httptest.NewRequest("GET", "/api/events?"+strings.ReplaceAll(q, ";", "%3B"), nil))
			var res Result
			if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, r := range res.Records {
				got += fmt.Sprint(r.Seq)
			}
			if got != want {
				t.Errorf("database %v, %q: %s, want %s", dir != "", q, got, want)
			}
		}
	}
}

func TestDNSSort(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, e := range []event.DNS{
		{Program: "wget", Query: "b.com", RecordType: "TXT", DurationMS: 5, Answers: []event.DNSRecord{{Type: "TXT", Data: "x"}}},
		{Program: "curl", Query: "c.com", RecordType: "A", Status: "NXDOMAIN", Server: netip.MustParseAddr("8.8.8.8")},
		{Program: "apt", Query: "a.com", RecordType: "AAAA", DurationMS: 40, Repeats: 3, Answers: []event.DNSRecord{{Type: "AAAA", Data: "::1"}}},
	} {
		if e.Status == "" {
			e.Status = event.NoError
		}
		e.Header = event.Header{Type: event.TypeDNS, PID: uint32(30 - i), Time: time.Now().Add(time.Duration(i) * time.Second)}
		s.AppendEvent(&e)
	}
	srv := NewServer(s, "127.0.0.1:0", Options{})
	for q, want := range map[string]string{
		"": "a c b", "order=asc": "b c a", "sort=program&order=asc": "a c b", "sort=pid&order=desc": "b c a", "sort=type&order=asc": "c a b",
		"sort=name&order=asc": "a b c", "sort=answer&order=asc": "a b c", "sort=server&order=desc": "c a b", "sort=took&order=desc": "a b c",
		"view=names": "a c b", "view=names&sort=name&order=desc": "c b a", "view=names&sort=lookups&order=desc": "a c b",
		"view=names&sort=failed&order=desc": "c a b", "view=names&sort=programs&order=asc": "a c b", "view=names&sort=first&order=asc": "b c a",
	} {
		w := httptest.NewRecorder()
		srv.handleDNS(w, httptest.NewRequest("GET", "/api/dns?"+q, nil))
		var res struct {
			Records []struct{ Raw struct{ Query string } }
			Names   []DNSName
		}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("%s: %v %s", q, err, w.Body)
		}
		var got []string
		for _, r := range res.Records {
			got = append(got, r.Raw.Query[:1])
		}
		for _, n := range res.Names {
			got = append(got, n.Name[:1])
		}
		if !slices.Equal(got, strings.Fields(want)) {
			t.Errorf("%q: %v, want %s", q, got, want)
		}
	}
}
