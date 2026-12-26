package timeline

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

func queryStore(t testing.TB, dir string) *Store {
	s, err := New(Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now()
	n := 0
	hdr := func(typ event.Type, pid uint32, comm string) event.Header {
		n++
		return event.Header{Type: typ, Time: now.Add(time.Duration(n-10) * time.Hour), PID: pid, PPID: 1, UID: 1000, Comm: comm}
	}
	box := &event.Containment{Runtime: "docker", ID: "a1e08cdea6488252c6cac1fb", Name: "web", Image: "nginx:1.2"}
	// 1
	s.AppendEvent(&event.Exec{Header: hdr(event.TypeExec, 10, "curl"), Filename: "/usr/bin/curl", Args: []string{"curl", "-s", "http://x.test/a b"}})
	// 2
	s.AppendEvent(&event.Net{Header: hdr(event.TypeNet, 10, "curl"), Protocol: "tcp", Dst: netip.MustParseAddr("10.1.20.5"), DstPort: 443})
	// 3
	s.AppendEvent(&event.Net{Header: hdr(event.TypeNet, 11, "Python3"), Protocol: "tcp", Dst: netip.MustParseAddr("2001:db8::5"), DstPort: 80})
	// 4
	s.AppendEvent(&event.DNS{Header: hdr(event.TypeDNS, 11, "python3"), Query: "a.example.com", RecordType: "A", Status: "NOERROR", DurationMS: 1.5,
		Answers: []event.DNSRecord{{Type: "CNAME", Data: "b.example.com"}, {Type: "A", Data: "10.1.99.1"}}})
	// 5
	f := &event.File{Header: hdr(event.TypeFile, 12, "vim"), Op: "open", Path: "/etc/100%_sure", Syscall: "openat"}
	f.Container = box
	s.AppendEvent(f)
	// 6
	g := &event.File{Header: hdr(event.TypeFile, 13, "rm"), Op: "unlink", Path: "/etc/shadow", Modify: true, Syscall: "unlink"}
	s.AppendEvent(g)
	// 7
	s.AppendAlert(detect.Alert{Time: g.Time.Add(time.Second), Rule: detect.Meta{ID: "SHADOW", Name: "Password file removed", MITRE: []string{"T1070.004"}}, Severity: detect.SevHigh,
		Message: "rm (13) did it", PID: 13, PPID: 1, Comm: "rm", Exe: "/usr/bin/rm", Cmdline: "rm -f /etc/shadow", Event: g,
		AncestryInfo: []detect.ProcInfo{{PID: 13, Comm: "rm"}, {PID: 2, Comm: "sshd"}}, Details: map[string]any{"domain": "d.test", "n": 7}})
	// 8
	s.AppendAlert(detect.Alert{Time: g.Time.Add(2 * time.Second), Rule: detect.Meta{ID: "ODD", Name: "Something odd"}, Severity: detect.SevLow, Message: "odd", Excluded: true, Deleted: true})
	return s
}

var kqlCases = map[string]string{
	"": "12345678", "comm: curl": "12", "comm: CURL": "12", "comm:py*": "34", "comm: (curl or vim)": "125", "comm: cur": "",
	"pid: 10 and type: net": "2", "pid:10 type:net": "2", "not pid: 10": "345678", "not (pid: 10 or pid: 11)": "5678", "pid: 1*": "1234567", "pid > 11 and pid <= 12": "5",
	"dst_port: (80 or 443)": "23", "dst_port: (not 80)": "124567" + "8", "dst_port: *": "23", "type: net and not dst_port: 80": "2",
	"dst: 10.0.0.0/8": "2", "dst: 10.1.16.0/20": "2", "dst: 10.1.32.0/20": "", "dst: 10.1.20.5/32": "2", "dst: 0.0.0.0/0": "2", "dst: 2001:db8::5": "3", "dst: 2001:db8:*": "3", "dst: 8.0.0.0/5": "2",
	"severity: high": "7", "severity >= low": "78", "severity > low": "7", "severity < high": "8", "severity: *": "78",
	"path: /etc/shadow": "67", "path: /etc/*": "567", `path: "/etc/*"`: "", "path: /etc/100%_sure": "5", "path: *%*": "5", "path: *_*": "5",
	"modify: true": "67", "modify: false": "5", "excluded: true": "8", "excluded: false and kind: alert": "7", "deleted: true": "8", "deleted: false": "1234567", "not deleted: true": "1234567", "deleted: false and kind: alert": "7",
	"syscall: unlink": "67", "exe: /usr/bin/*": "17", "cmdline: -s http": "1", `cmdline: "shadow"`: "7", "cmdline: rm*shadow": "7", "args: -s": "1", `args: "http://x.test/a b"`: "1",
	"query: a.example.com": "4", "query: *.example.com": "4", "answers.data: 10.1.99.1": "4", "answers.type: (A and CNAME)": "4", "answers.type: AAAA": "", "duration_ms > 1": "4", "duration_ms: 1.5": "4",
	"container: web": "5", "container: nginx*": "5", "container: *": "5", "container: a1e08cdea6488252c6cac1fb": "5", "container.image: nginx:1.2": "5", "not container: *": "1234678",
	"rule: SHADOW": "7", "rule: password": "7", "rule.name: file": "7", "mitre: T1070*": "7", "rule: *": "78", "ancestry_info.comm: sshd": "7", "domain: d.test": "7", "details.n: 7": "7", "details.n > 6": "7", "details.none: *": "",
	"time > now-5h": "678", "time >= now-90000m and time < now-510m": "1", "@timestamp > now-5h": "678",
	"shadow": "67", "x.test": "1", `"did it"`: "7", "did it": "7", "curl or vim": "125", "curl and net": "2", "not curl": "345678", "10.1.20.5": "2", "2001:db8::5": "3", "http://x.test/a": "1", `"a.example.com"`: "4", "a.*.com": "4",
	"comm: rm or comm: vim and not type: file": "67", "(comm: rm or comm: vim) and type: file": "56", "NOT comm: rm AND type: file": "5", `comm: "rm" kind: alert`: "7", "uid >= 1000": "123456",
	`comm: r\m`: "67", "not not comm: rm": "67",
}

func TestKQL(t *testing.T) {
	stores := map[string]*Store{"database": queryStore(t, t.TempDir()), "memory": queryStore(t, "")}
	for q, want := range kqlCases {
		e, err := parseQuery(q, time.Now())
		if err != nil {
			t.Errorf("%q: %v", q, err)
			continue
		}
		for name, s := range stores {
			f := Filter{Asc: true}
			if e != nil {
				f.exprs = []*expr{e}
			}
			got := ""
			for _, r := range s.Query(f).Records {
				got += fmt.Sprint(r.Seq)
			}
			if got != want {
				c, args := "", []any(nil)
				if e != nil {
					c, args = e.sql()
				}
				t.Errorf("%s, %q: got %s, want %s\n%s %v", name, q, got, want, c, args)
			}
		}
	}
}

func TestKQLErrors(t *testing.T) {
	for q, want := range map[string]string{
		"comm:": "value is missing", "comm: (a or": "value is missing", "comm: (a": "not closed", "(comm: a": "not closed", "a)": "without a (", `comm: "a`: "quote",
		"nonsense: 1": "no field", "com: a": "similar: comm", "pid: abc": "is a number", "comm > a": "only works with", "severity: big": "severities are", "time > yesterday": "a time looks",
		"modify: maybe": "true or false", "and": "", "comm: a and": "too early", ": a": "name of a field", "answers: { type: A }": "", "dst: 2001:db8::/32": "IPv4", "comm: a*b*c*d*e*f*g*h*i*j*k*l*m": "too many *",
		strings.Repeat("(", 100): "nested", strings.Repeat("a or ", 300) + "a": "too many conditions", strings.Repeat("x", 9000): "too long",
	} {
		_, err := parseQuery(q, time.Now())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: %v, want %q", q, err, want)
		}
	}
}

// TestFieldsSQL runs every test on every field, to find SQL that is wrong.
func TestFieldsSQL(t *testing.T) {
	db, mem := queryStore(t, t.TempDir()), queryStore(t, "")
	for name, f := range fieldTable() {
		qs := []string{name + ": *", name + ": 1*", "not " + name + ": *"}
		switch f.Kind {
		case "number":
			qs = append(qs, name+" >= 0", name+": 1")
		case "any":
			qs = append(qs, name+" >= 0", name+": a")
		case "true or false":
			qs = []string{name + ": *", name + ": true", name + ": false"}
		case "time":
			qs = []string{name + " > now-1h"}
		case "severity":
			qs = []string{name + ": high"}
		default:
			qs = append(qs, name+": a")
		}
		for _, q := range qs {
			e, err := parseQuery(q, time.Now())
			if err != nil {
				t.Errorf("%s: %v", q, err)
				continue
			}
			flt := Filter{exprs: []*expr{e}, Limit: 100}
			c, args := e.sql()
			if err := db.log.Rows(nil, `SELECT 1 FROM events WHERE seq < 0 AND `+c, args...); err != nil {
				t.Errorf("%s: %v\n%s", q, err, c)
			}
			if a, b := db.Query(flt).Matched, mem.Query(flt).Matched; a != b {
				t.Errorf("%s: %d in the database, %d in memory\n%s", q, a, b, c)
			}
		}
		db.recentValues(f, "a")
	}
}

func TestQueryAPI(t *testing.T) {
	s := queryStore(t, t.TempDir())
	srv := NewServer(s, "127.0.0.1:0", Options{})
	get := func(h func(w *httptest.ResponseRecorder), code int) string {
		w := httptest.NewRecorder()
		h(w)
		if w.Code != code {
			t.Errorf("status %d, want %d: %s", w.Code, code, w.Body)
		}
		return w.Body.String()
	}
	events := func(q url.Values, code int) string {
		return get(func(w *httptest.ResponseRecorder) {
			srv.handleEvents(w, httptest.NewRequest("GET", "/api/events?"+q.Encode(), nil))
		}, code)
	}
	var res Result
	json.Unmarshal([]byte(events(url.Values{"kql": {"comm: rm"}, "filter": {`not kind: "alert"`, `pid: "13"`}}, 200)), &res)
	if len(res.Records) != 1 || res.Records[0].Seq != 6 {
		t.Errorf("filters: %+v", res.Records)
	}
	if b := events(url.Values{"filter": {"comm: rm", "pid: x"}}, 400); !strings.Contains(b, `"pos":5`) || !strings.Contains(b, `"in":"filter"`) {
		t.Error(b)
	}
	csv := get(func(w *httptest.ResponseRecorder) {
		srv.handleExport(w, httptest.NewRequest("GET", "/api/export?kql=comm:vim", nil))
	}, 200)
	if strings.Count(csv, "\n") != 2 {
		t.Errorf("export: %s", csv)
	}
	for q, want := range map[string][]string{"field=comm&start=": {"curl", "rm", "python3"}, "field=comm&start=PY": {"python3"}, "field=query&start=": {"a.example.com"}, "field=exe": {"/usr/bin/curl", "/usr/bin/rm"},
		"field=path&start=/etc/s": {"/etc/shadow"}, "field=modify": {"true"}, "field=bad": nil, "field=args": nil, "field=container": {"a1e08cdea6488252c6cac1fb"}} {
		var got struct{ Values []string }
		json.Unmarshal([]byte(get(func(w *httptest.ResponseRecorder) {
			srv.handleValues(w, httptest.NewRequest("GET", "/api/values?"+q, nil))
		}, 200)), &got)
		for _, v := range want {
			if !slices.ContainsFunc(got.Values, func(g string) bool { return strings.EqualFold(g, v) }) {
				t.Errorf("%s: %v, want %v", q, got.Values, want)
			}
		}
		if want == nil && len(got.Values) > 0 {
			t.Errorf("%s: %v", q, got.Values)
		}
	}
}

func TestParseWhen(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	for s, want := range map[string]string{"2026-12-01": "2026-12-01T00:00:00Z 24h0m0s", "2026-12-01 10:20": "2026-12-01T10:20:00Z 1m0s", "now-2d": "2026-12-20T12:00:00Z 1ns",
		"now": "2026-12-22T12:00:00Z 1ns", "2026-12-01T10:20:30Z": "2026-12-01T10:20:30Z 1ns"} {
		lo, hi, ok := parseWhen(s, now)
		if got := fmt.Sprint(time.Unix(0, lo).UTC().Format(time.RFC3339), " ", time.Duration(hi-lo)); !ok || got != want {
			t.Errorf("%s: %s %v, want %s", s, got, ok, want)
		}
	}
	for _, s := range []string{"now-", "now-5", "now5m", "-", "now-xm", "12:00"} {
		if _, _, ok := parseWhen(s, now); ok {
			t.Errorf("%q accepted", s)
		}
	}
}

func FuzzKQL(f *testing.F) {
	for q := range kqlCases {
		f.Add(q)
	}
	s := queryStore(f, f.TempDir())
	f.Fuzz(func(t *testing.T, q string) {
		e, err := parseQuery(q, time.Now())
		if err != nil {
			if qe := err.(*QueryError); qe.Pos < 0 || qe.Pos > len([]rune(q)) {
				t.Errorf("%q: position %d", q, qe.Pos)
			}
			return
		}
		if e == nil {
			return
		}
		c, args := e.sql()
		if strings.Count(c, "?") != len(args) {
			t.Fatalf("%q: %d arguments for %s", q, len(args), c)
		}
		if err := s.log.Rows(nil, `SELECT 1 FROM events WHERE seq < 0 AND `+c, args...); err != nil {
			t.Fatalf("%q: %v\n%s", q, err, c)
		}
	})
}
