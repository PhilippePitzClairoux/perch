package timeline

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/browser"
	"github.com/perch/perch/internal/deps"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

func mkEvent(pid uint32, comm, file string) event.Event {
	return &event.Exec{
		Header:   event.Header{Type: event.TypeExec, Time: time.Now(), PID: pid, Comm: comm},
		Filename: file, Args: []string{file, "--flag"},
	}
}

func TestNilStoreSafe(t *testing.T) {
	var s *Store
	s.AppendEvent(mkEvent(1, "x", "/bin/x"))
	s.AppendAlert(detect.Alert{})
	s.AppendResponse("kill", "x", 1, nil, nil)
	if r := s.Query(Filter{}); r.Total != 0 {
		t.Fatal("nil store should be empty")
	}
	if s.Stats().Total != 0 {
		t.Fatal("nil stats")
	}
	s.Close()
}

func TestStoreModePersistAndSearch(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	s, err := New(Config{Dir: dir, Max: 5, SegmentBytes: 400})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 60; i++ {
		s.AppendEvent(mkEvent(uint32(1000+i), "curl", "/usr/bin/curl"))
	}
	s.AppendAlert(detect.Alert{
		Time: time.Now(), Rule: detect.Meta{ID: "EXEC_FROM_TMP"},
		Severity: detect.SevHigh, PID: 9, Comm: "evil", Message: "bad",
	})
	if len(s.buf) != 0 {
		t.Fatalf("%d records kept in memory", len(s.buf))
	}
	all := s.Query(Filter{Limit: 1000})
	if all.Total != 61 {
		t.Fatalf("Query Total=%d, want 61", all.Total)
	}
	if all.Records[0].Type != "EXEC_FROM_TMP" {
		t.Fatalf("Query not newest-first: %q", all.Records[0].Type)
	}
	// Disk search honours the filter across segments.
	if r := s.Query(Filter{Kinds: []string{KindAlert}}); r.Matched != 1 {
		t.Fatalf("disk kind filter matched %d", r.Matched)
	}
	st := s.DiskStats()
	// The SQLite store keeps live rows in one database file; archive segments
	// appear only under retention pressure (covered in internal/store tests).
	if st.ActiveBytes == 0 {
		t.Fatalf("expected a non-empty live database, got ActiveBytes=0")
	}
	if st.Records != 61 {
		t.Fatalf("DiskStats records=%d, want 61", st.Records)
	}
	s.Close()

	// Reopen: seq continues, and the full history is still searchable.
	s2, err := New(Config{Dir: dir, Max: 5, SegmentBytes: 400})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if r := s2.Query(Filter{Limit: 1000}); r.Total != 61 {
		t.Fatalf("after reopen Query Total=%d, want 61", r.Total)
	}
	s2.AppendEvent(mkEvent(5000, "bash", "/bin/bash"))
	if last := s2.Query(Filter{Limit: 1}).Records[0]; last.Seq != 62 {
		t.Fatalf("seq did not continue after reopen: %d", last.Seq)
	}
}

func TestAppendQueryPersist(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "timeline.ndjson")
	s, err := New(Config{File: file, Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	s.AppendEvent(mkEvent(100, "curl", "/usr/bin/curl"))
	s.AppendAlert(detect.Alert{
		Time: time.Now(), Rule: detect.Meta{ID: "EXEC_FROM_TMP", MITRE: []string{"T1059"}},
		Severity: detect.SevHigh, PID: 101, Comm: "evil", Message: "executed /tmp/evil",
	})
	s.AppendEvent(mkEvent(102, "sshd", "/usr/sbin/sshd"))

	// Newest first.
	all := s.Query(Filter{})
	if all.Total != 3 || len(all.Records) != 3 {
		t.Fatalf("want 3 records, got total=%d len=%d", all.Total, len(all.Records))
	}
	if all.Records[0].Comm != "sshd" {
		t.Fatalf("not newest-first: %q", all.Records[0].Comm)
	}

	// Kind filter.
	if r := s.Query(Filter{Kinds: []string{KindAlert}}); r.Matched != 1 || r.Records[0].Type != "EXEC_FROM_TMP" {
		t.Fatalf("kind filter: %+v", r)
	}
	// Severity filter excludes events.
	if r := s.Query(Filter{MinSeverity: "medium"}); r.Matched != 1 {
		t.Fatalf("severity filter matched %d", r.Matched)
	}
	// Text search hits the raw JSON (args), not just summary.
	if r := s.Query(Filter{Text: "--flag"}); r.Matched != 2 {
		t.Fatalf("text search matched %d", r.Matched)
	}
	// PID filter.
	if r := s.Query(Filter{HasPID: true, PID: 101}); r.Matched != 1 {
		t.Fatalf("pid filter matched %d", r.Matched)
	}

	s.Close()

	// Persistence: a fresh store over the same file reloads history.
	s2, err := New(Config{File: file, Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if r := s2.Query(Filter{}); r.Total != 3 {
		t.Fatalf("reload lost records: %d", r.Total)
	}
	// Seq continues after reload.
	s2.AppendEvent(mkEvent(103, "bash", "/bin/bash"))
	last := s2.Query(Filter{Limit: 1}).Records[0]
	if last.Seq != 4 {
		t.Fatalf("seq did not continue: %d", last.Seq)
	}

	// The on-disk file has one NDJSON line per record.
	b, _ := os.ReadFile(file)
	var lines int
	for _, c := range b {
		if c == '\n' {
			lines++
		}
	}
	if lines != 4 {
		t.Fatalf("want 4 NDJSON lines, got %d", lines)
	}
}

func TestRingEviction(t *testing.T) {
	s, _ := New(Config{Max: 3})
	for i := 0; i < 5; i++ {
		s.AppendEvent(mkEvent(uint32(i), "p", "/bin/p"))
	}
	r := s.Query(Filter{})
	if r.Total != 3 {
		t.Fatalf("ring should hold 3, got %d", r.Total)
	}
	// Oldest two (pid 0,1) evicted; newest is pid 4.
	if r.Records[0].PID != 4 {
		t.Fatalf("newest pid = %d", r.Records[0].PID)
	}
}

func TestServerAPI(t *testing.T) {
	s, _ := New(Config{Max: 10})
	s.AppendEvent(mkEvent(100, "curl", "/usr/bin/curl"))
	s.AppendAlert(detect.Alert{Time: time.Now(), Rule: detect.Meta{ID: "R"}, Severity: detect.SevCritical, Message: "bad"})

	srv := NewServer(s, "127.0.0.1:0", Options{})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	// GUI index served.
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("index: %v status=%v", err, resp.StatusCode)
	}

	// Events API with a kind filter.
	resp, _ = http.Get(ts.URL + "/api/events?kind=alert")
	var res Result
	json.NewDecoder(resp.Body).Decode(&res)
	resp.Body.Close()
	if res.Matched != 1 || res.Records[0].Type != "R" {
		t.Fatalf("api events: %+v", res)
	}

	// Stats API.
	resp, _ = http.Get(ts.URL + "/api/stats")
	var st Stats
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if st.Total != 2 || st.Kinds["alert"] != 1 {
		t.Fatalf("api stats: %+v", st)
	}

	// A POST without the custom header is refused (CSRF guard).
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/exclusions", nil)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("headerless POST should be forbidden, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// An unknown method is still refused.
	req, _ = http.NewRequest(http.MethodPut, ts.URL+"/api/events", nil)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT should be refused, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// TestSecurityHardening covers the anti-DNS-rebinding Host pin, CSV formula-
// injection neutralization, and anti-clickjacking headers.
func TestSecurityHardening(t *testing.T) {
	s, _ := New(Config{Max: 10})
	s.append(Record{Time: time.Now(), Kind: KindAlert, Type: "YARA", Severity: "high", PID: 1, Comm: "=cmd|'/c calc'!A1", Summary: "@SUM(1)"})
	srv := NewServer(s, "127.0.0.1:0", Options{})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	do := func(host string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/events", nil)
		if host != "" {
			req.Host = host
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Rebinding: an attacker domain in Host is rejected.
	if resp := do("attacker.example.com"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("rebinding Host should be 403, got %d", resp.StatusCode)
	}
	// Loopback / localhost Hosts are still served.
	if resp := do("127.0.0.1:7117"); resp.StatusCode != 200 {
		t.Fatalf("loopback Host should be 200, got %d", resp.StatusCode)
	}
	if resp := do("localhost:7117"); resp.StatusCode != 200 {
		t.Fatalf("localhost Host should be 200, got %d", resp.StatusCode)
	}

	// Anti-clickjacking headers.
	resp := do("127.0.0.1")
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("missing X-Frame-Options: %q", resp.Header.Get("X-Frame-Options"))
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("CSP missing frame-ancestors: %q", resp.Header.Get("Content-Security-Policy"))
	}

	// CSV formula injection: hostile comm/summary are neutralized.
	eresp, _ := http.Get(ts.URL + "/api/export?format=csv&kind=alert")
	b, _ := io.ReadAll(eresp.Body)
	eresp.Body.Close()
	for _, f := range strings.Split(strings.ReplaceAll(string(b), "\r", ""), ",") {
		if strings.HasPrefix(f, "=") || strings.HasPrefix(f, "@") || strings.HasPrefix(f, "+") {
			t.Errorf("CSV formula not neutralized: %q", f)
		}
	}

	// hostAllower treats a wildcard bind as unrestrictable (operator opt-in).
	if !hostAllower("0.0.0.0:7117", "")("whatever.example.com") {
		t.Errorf("wildcard bind should not pin Host")
	}
	// A non-loopback bind pins to that exact host.
	ok := hostAllower("10.0.0.5:7117", "")
	if ok("evil.example.com") || !ok("10.0.0.5:7117") {
		t.Errorf("explicit-IP bind should accept only that IP")
	}
	// The console's own name is accepted, and nothing that resembles it.
	ok = hostAllower("127.0.0.1:7117", "perch.local")
	if !ok("perch.local:7117") || !ok("Perch.Local") || !ok("127.0.0.1:7117") || ok("evil.perch.local:7117") || ok("perch.local.evil.com") {
		t.Errorf("only the console's own name should be accepted")
	}
	if hostAllower("127.0.0.1:7117", "")("perch.local:7117") {
		t.Errorf("perch.local should be refused when it is not set")
	}
}

func TestVulnAPI(t *testing.T) {
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{})
	// Seed a scan result as if the background scanner had run.
	srv.vulnRep = &deps.VulnReport{
		Scanner: "trivy", Available: true, ScannedAt: time.Now(),
		Summary: map[string]int{"critical": 1, "high": 2},
		Targets: []deps.TargetReport{{
			Target: "alpine:3.10", Kind: "image",
			Summary: map[string]int{"critical": 1},
			Vulns:   []deps.Vuln{{ID: "CVE-2021-36159", Severity: "critical", Pkg: "apk-tools", Target: "alpine:3.10"}},
		}},
	}
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	// GET /api/vulns returns the full report.
	resp, _ := http.Get(ts.URL + "/api/vulns")
	var rep deps.VulnReport
	json.NewDecoder(resp.Body).Decode(&rep)
	resp.Body.Close()
	if !rep.Available || rep.Summary["critical"] != 1 || len(rep.Targets) != 1 {
		t.Fatalf("vulns report: %+v", rep)
	}
	if rep.Targets[0].Vulns[0].ID != "CVE-2021-36159" {
		t.Fatalf("finding lost: %+v", rep.Targets[0])
	}

	// GET /api/deps carries a compact vuln summary.
	resp, _ = http.Get(ts.URL + "/api/deps")
	var dep map[string]any
	json.NewDecoder(resp.Body).Decode(&dep)
	resp.Body.Close()
	v, ok := dep["vulns"].(map[string]any)
	if !ok || v["available"] != true {
		t.Fatalf("deps vuln summary missing: %v", dep["vulns"])
	}

	// POST /api/vulns is refused when scanning is disabled (VulnScan=false).
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/vulns", nil)
	req.Header.Set("X-Perch", "1")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /api/vulns disabled should be 503, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestBrowserAPIDisabled(t *testing.T) {
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{}) // BrowserTrack off
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	resp, _ := http.Get(ts.URL + "/api/browser")
	var body map[string]any
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if body["enabled"] != false {
		t.Fatalf("browser API should report enabled=false when off: %v", body)
	}
}

func TestBrowserAPIEnabled(t *testing.T) {
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{BrowserTrack: true})
	// Seed a snapshot as if a read had happened, so no real host files are read.
	srv.browserRep = browser.Report{
		Collected: time.Now(),
		Visits: []browser.Visit{
			{URL: "https://example.com/a", Host: "example.com", VisitCount: 3, Browser: "Chrome", User: "alice"},
			{URL: "https://example.com/b", Host: "example.com", VisitCount: 1, Browser: "Chrome", User: "alice"},
		},
		Sources: []browser.Source{{Browser: "Chrome", User: "alice", Available: true, Count: 2}},
	}
	srv.browserAt = time.Now()
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	resp, _ := http.Get(ts.URL + "/api/browser")
	var body map[string]any
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if body["enabled"] != true {
		t.Fatalf("browser API should be enabled: %v", body)
	}
	if v, ok := body["visits"].([]any); !ok || len(v) != 2 {
		t.Fatalf("expected 2 visits, got %v", body["visits"])
	}
	// The domain rollup should collapse the two example.com URLs.
	doms, ok := body["domains"].([]any)
	if !ok || len(doms) != 1 {
		t.Fatalf("expected 1 domain, got %v", body["domains"])
	}
	d0 := doms[0].(map[string]any)
	if d0["host"] != "example.com" || d0["visits"].(float64) != 4 {
		t.Fatalf("domain rollup wrong: %v", d0)
	}
}

func TestExclusionAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclusions.yml")
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{ExclusionsPath: path})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	post := func(p, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+p, strings.NewReader(body))
		req.Header.Set("X-Perch", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Add one.
	resp := post("/api/exclusions", `{"id":"ci","reason":"CI runner","rules":["TMP_EXEC"],"exe":["/opt/ci/*"]}`)
	if resp.StatusCode != 200 {
		t.Fatalf("add status %d", resp.StatusCode)
	}
	resp.Body.Close()

	// An invalid (empty) exclusion is rejected.
	resp = post("/api/exclusions", `{}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty exclusion should be rejected, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// List shows the one we added.
	resp, _ = http.Get(ts.URL + "/api/exclusions")
	var list struct {
		Total      int                   `json:"total"`
		Exclusions []struct{ ID string } `json:"exclusions"`
	}
	json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if list.Total != 1 || list.Exclusions[0].ID != "ci" {
		t.Fatalf("list: %+v", list)
	}

	// Delete by id.
	resp = post("/api/exclusions/delete", `{"id":"ci"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("delete status %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp, _ = http.Get(ts.URL + "/api/exclusions")
	json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if list.Total != 0 {
		t.Fatalf("after delete total=%d", list.Total)
	}

	// Cross-origin write is refused.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/exclusions", strings.NewReader(`{}`))
	req.Header.Set("X-Perch", "1")
	req.Header.Set("Origin", "http://evil.example")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin should be forbidden, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// TestExclusionDeleteByPID verifies the delete endpoint removes every exclusion
// whose pid matcher contains the given pid, and leaves the others alone.
func TestExclusionUpdateInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclusions.yml")
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{ExclusionsPath: path})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	post := func(p, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+p, strings.NewReader(body))
		req.Header.Set("X-Perch", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	post(`/api/exclusions`, `{"id":"a","rules":["R1"],"comm":["one"]}`).Body.Close()
	post(`/api/exclusions`, `{"id":"b","rules":["R2"],"comm":["two"]}`).Body.Close()

	// Replace index 0 in place: count stays 2, the entry is overwritten.
	resp := post(`/api/exclusions`, `{"id":"a2","rules":["R1b"],"comm":["edited"],"replace_index":0}`)
	var out struct {
		Total      int `json:"total"`
		Exclusions []struct {
			ID    string   `json:"id"`
			Rules []string `json:"rules"`
			Comm  []string `json:"comm"`
		} `json:"exclusions"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if out.Total != 2 {
		t.Fatalf("total=%d, want 2 (update must not append)", out.Total)
	}
	if out.Exclusions[0].ID != "a2" || out.Exclusions[0].Comm[0] != "edited" || out.Exclusions[0].Rules[0] != "R1b" {
		t.Fatalf("index 0 not replaced: %+v", out.Exclusions[0])
	}
	if out.Exclusions[1].ID != "b" {
		t.Fatalf("index 1 should be untouched: %+v", out.Exclusions[1])
	}

	// An out-of-range replace_index is a 400.
	resp = post(`/api/exclusions`, `{"rules":["X"],"replace_index":9}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("out-of-range replace_index should 400, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestBundleAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclusions.yml")
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{ExclusionsPath: path})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	post := func(p, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+p, strings.NewReader(body))
		req.Header.Set("X-Perch", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Three Steam exclusions that share an app directory.
	for _, p := range []string{
		"/home/x/.local/share/Steam/steamapps/common/A/run",
		"/home/x/.local/share/Steam/steamapps/common/B/run",
		"/home/x/.local/share/Steam/steamapps/common/C/run",
	} {
		resp := post("/api/exclusions", `{"exe":["`+p+`"],"reason":"game"}`)
		if resp.StatusCode != 200 {
			t.Fatalf("add status %d", resp.StatusCode)
		}
		resp.Body.Close()
	}

	// They surface as one bundle.
	resp, _ := http.Get(ts.URL + "/api/exclusions/bundles?min=3")
	var bl struct {
		Bundles []struct {
			Prefix  string `json:"prefix"`
			Pattern string `json:"pattern"`
			Count   int    `json:"count"`
		} `json:"bundles"`
	}
	json.NewDecoder(resp.Body).Decode(&bl)
	resp.Body.Close()
	if len(bl.Bundles) != 1 || bl.Bundles[0].Count != 3 ||
		bl.Bundles[0].Prefix != "/home/x/.local/share/Steam/steamapps/common" {
		t.Fatalf("bundles: %+v", bl.Bundles)
	}

	// Applying it replaces the three with one prefix exclusion.
	resp = post("/api/exclusions/bundle", `{"prefix":"/home/x/.local/share/Steam/steamapps/common"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("apply status %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp, _ = http.Get(ts.URL + "/api/exclusions")
	var list struct {
		Total      int `json:"total"`
		Exclusions []struct {
			Exe []string `json:"exe"`
		} `json:"exclusions"`
	}
	json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if list.Total != 1 || len(list.Exclusions[0].Exe) != 1 ||
		list.Exclusions[0].Exe[0] != "/home/x/.local/share/Steam/steamapps/common/*" {
		t.Fatalf("after bundle: %+v", list)
	}

	// A prefix that no longer corresponds to a bundle is a 404.
	resp = post("/api/exclusions/bundle", `{"prefix":"/nope"}`)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("stale bundle apply should 404, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// TestOnExclusionsChanged verifies the monitor-reload hook fires once for every
// successful write (add, delete, consolidate) so edits apply immediately, and
// not for a rejected write.
func TestOnExclusionsChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclusions.yml")
	s, _ := New(Config{Max: 10})
	var fired int
	srv := NewServer(s, "127.0.0.1:0", Options{
		ExclusionsPath:      path,
		OnExclusionsChanged: func() { fired++ },
	})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	post := func(p, body string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+p, strings.NewReader(body))
		req.Header.Set("X-Perch", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// Two adds that share an app directory, then consolidate and delete.
	post("/api/exclusions", `{"exe":["/opt/vendor/app/A/run"],"reason":"a"}`)
	post("/api/exclusions", `{"exe":["/opt/vendor/app/B/run"],"reason":"b"}`)
	if fired != 2 {
		t.Fatalf("after 2 adds fired=%d, want 2", fired)
	}

	// A rejected (empty) add must not fire the hook.
	if code := post("/api/exclusions", `{}`); code != http.StatusBadRequest {
		t.Fatalf("empty add status %d", code)
	}
	if fired != 2 {
		t.Fatalf("rejected add changed fired to %d", fired)
	}

	// Consolidate the two into one prefix exclusion.
	if code := post("/api/exclusions/bundle", `{"prefix":"/opt/vendor/app"}`); code != 200 {
		t.Fatalf("bundle status %d", code)
	}
	if fired != 3 {
		t.Fatalf("after bundle fired=%d, want 3", fired)
	}

	// Delete the merged exclusion.
	if code := post("/api/exclusions/delete", `{"index":0}`); code != 200 {
		t.Fatalf("delete status %d", code)
	}
	if fired != 4 {
		t.Fatalf("after delete fired=%d, want 4", fired)
	}
}

// TestSuggestionDismissAPI verifies clearing suggestions (one, all, reset)
// through the API so dismissed suggestions stop being returned.
func TestSuggestionDismissAPI(t *testing.T) {
	dir := t.TempDir()
	tlPath := filepath.Join(dir, "timeline.ndjson")
	lines := []string{
		`{"kind":"alert","type":"TMP_EXEC","comm":"app","raw":{"exe":"/tmp/app"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"app","raw":{"exe":"/tmp/app"}}`,
		`{"kind":"alert","type":"TMP_EXEC","comm":"app","raw":{"exe":"/tmp/app"}}`,
	}
	if err := os.WriteFile(tlPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{
		ExclusionsPath: filepath.Join(dir, "exclusions.yml"),
		TimelinePath:   tlPath,
		DismissedPath:  filepath.Join(dir, "suggest-dismissed.json"),
		SuggestMin:     2,
	})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	post := func(p, body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+p, strings.NewReader(body))
		req.Header.Set("X-Perch", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	count := func() (int, int) {
		resp, _ := http.Get(ts.URL + "/api/suggestions?min=2")
		var out struct {
			Total   int `json:"total"`
			Cleared int `json:"cleared"`
		}
		json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return out.Total, out.Cleared
	}

	if n, _ := count(); n != 1 {
		t.Fatalf("initial suggestions=%d, want 1", n)
	}

	// Clear by rule+exe.
	resp := post("/api/suggestions/dismiss", `{"rule":"TMP_EXEC","exe":"/tmp/app"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("dismiss one status %d", resp.StatusCode)
	}
	resp.Body.Close()
	if n, c := count(); n != 0 || c != 1 {
		t.Fatalf("after clear one: total=%d cleared=%d, want 0/1", n, c)
	}

	// Reset restores it.
	resp = post("/api/suggestions/dismiss", `{"reset":true}`)
	if resp.StatusCode != 200 {
		t.Fatalf("reset status %d", resp.StatusCode)
	}
	resp.Body.Close()
	if n, c := count(); n != 1 || c != 0 {
		t.Fatalf("after reset: total=%d cleared=%d, want 1/0", n, c)
	}

	// Clear all.
	resp = post("/api/suggestions/dismiss", `{"all":true}`)
	if resp.StatusCode != 200 {
		t.Fatalf("dismiss all status %d", resp.StatusCode)
	}
	resp.Body.Close()
	if n, _ := count(); n != 0 {
		t.Fatalf("after clear all suggestions=%d, want 0", n)
	}

	// An empty dismiss body is a 400.
	resp = post("/api/suggestions/dismiss", `{}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty dismiss should 400, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

// TestDepsAPI checks the /api/deps route is wired and returns a well-formed
// inventory. Contents reflect the host, so only the shape is asserted.
func TestDepsAPI(t *testing.T) {
	s, _ := New(Config{Max: 10})
	srv := NewServer(s, "127.0.0.1:0", Options{})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/deps")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var out struct {
		Collected string           `json:"collected"`
		Sources   []map[string]any `json:"sources"`
		Packages  []map[string]any `json:"packages"`
		Images    []map[string]any `json:"images"`
		Counts    map[string]int   `json:"counts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Counts == nil {
		t.Fatal("missing counts")
	}
	if len(out.Packages) != out.Counts["packages"] {
		t.Fatalf("packages len %d != counts %d", len(out.Packages), out.Counts["packages"])
	}
}

func TestExcludedAlertRecorded(t *testing.T) {
	s, _ := New(Config{Max: 10})
	s.AppendAlert(detect.Alert{
		Time: time.Now(), Rule: detect.Meta{ID: "R"}, Severity: detect.SevHigh,
		Message: "x", Excluded: true, ExcludedBy: "ci",
	})
	r := s.Query(Filter{})
	if len(r.Records) != 1 || !r.Records[0].Excluded {
		t.Fatalf("excluded flag lost: %+v", r.Records)
	}
	// Searchable by the word "excluded".
	if s.Query(Filter{Text: "excluded"}).Matched != 1 {
		t.Fatal("excluded record not searchable by 'excluded'")
	}
}

func TestGzipRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "timeline.ndjson.gz")
	s, err := New(Config{File: path, Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !s.compress {
		t.Fatal(".gz suffix should enable compression")
	}
	for i := 0; i < 20; i++ {
		s.AppendAlert(detect.Alert{Time: time.Now(), Rule: detect.Meta{ID: "R"}, Severity: detect.SevHigh, Message: "m"})
	}
	s.Close()

	// File must be a valid gzip stream (magic bytes).
	raw, _ := os.ReadFile(path)
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		t.Fatal("file is not gzip")
	}

	// A fresh store loads the history back, then appends a new gzip member.
	s2, err := New(Config{File: path, Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Query(Filter{}).Total; got != 20 {
		t.Fatalf("reloaded %d records, want 20", got)
	}
	s2.AppendAlert(detect.Alert{Time: time.Now(), Rule: detect.Meta{ID: "R2"}, Severity: detect.SevLow, Message: "m2"})
	s2.Close()

	// Everything (both members) reads back.
	s3, _ := New(Config{File: path, Max: 100})
	if got := s3.Query(Filter{}).Total; got != 21 {
		t.Fatalf("after reopen %d records, want 21 (multistream append)", got)
	}
	s3.Close()
}

func TestSeries(t *testing.T) {
	s, _ := New(Config{Max: 100})
	now := time.Now()
	mk := func(off time.Duration, k, typ string) {
		s.append(Record{Time: now.Add(off), Kind: k, Type: typ})
	}
	mk(-50*time.Minute, KindEvent, "exec")
	mk(-50*time.Minute, KindEvent, "net")
	mk(-1*time.Minute, KindEvent, "exec")
	mk(-1*time.Minute, KindAlert, "R")
	res := s.Series(time.Hour, 60)
	if len(res.Buckets) != 60 {
		t.Fatalf("buckets=%d want 60", len(res.Buckets))
	}
	var exec, net, alert int
	for _, b := range res.Buckets {
		exec += b.Exec
		net += b.Net
		alert += b.Alert
	}
	if exec != 2 || net != 1 || alert != 1 {
		t.Fatalf("totals exec=%d net=%d alert=%d", exec, net, alert)
	}
}

func TestMetricsHealthExport(t *testing.T) {
	s, _ := New(Config{Max: 10})
	s.AppendEvent(mkEvent(100, "curl", "/usr/bin/curl"))
	s.AppendAlert(detect.Alert{
		Time: time.Now(), Rule: detect.Meta{ID: "EXEC_FROM_TMP", MITRE: []string{"T1059"}},
		Severity: detect.SevHigh, PID: 101, Comm: "evil", Message: "executed /tmp/evil",
	})
	srv := NewServer(s, "127.0.0.1:0", Options{})
	ts := httptest.NewServer(srv.srv.Handler)
	defer ts.Close()

	get := func(p string) (int, string) {
		resp, err := http.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// /metrics
	code, body := get("/metrics")
	if code != 200 {
		t.Fatalf("/metrics status %d", code)
	}
	for _, want := range []string{"perch_records_total 2", `perch_alerts_by_severity{severity="high"} 1`, "perch_uptime_seconds"} {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q in:\n%s", want, body)
		}
	}

	// /healthz
	code, body = get("/healthz")
	if code != 200 {
		t.Fatalf("/healthz status %d", code)
	}
	var h struct {
		Status  string `json:"status"`
		Records int    `json:"records"`
	}
	if json.Unmarshal([]byte(body), &h) != nil || h.Status != "ok" || h.Records != 2 {
		t.Fatalf("/healthz unexpected: %s", body)
	}

	// /api/export CSV: header + one data row per record.
	code, body = get("/api/export")
	if code != 200 {
		t.Fatalf("/api/export status %d", code)
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "seq,time,kind,type") {
		t.Fatalf("csv export wrong shape (%d lines):\n%s", len(lines), body)
	}

	// /api/export NDJSON honouring a kind filter.
	code, body = get("/api/export?format=ndjson&kind=alert")
	if code != 200 {
		t.Fatalf("ndjson export status %d", code)
	}
	nd := strings.Split(strings.TrimSpace(body), "\n")
	if len(nd) != 1 || !strings.Contains(nd[0], "EXEC_FROM_TMP") {
		t.Fatalf("ndjson export wrong: %s", body)
	}
}

func TestSummarize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tl.ndjson")
	lines := []string{
		`{"seq":1,"time":"2026-12-20T10:00:00Z","kind":"alert","type":"EXEC_FROM_TMP","severity":"high","comm":"evil"}`,
		`{"seq":2,"time":"2026-12-20T10:01:00Z","kind":"alert","type":"EXEC_FROM_TMP","severity":"high","comm":"evil"}`,
		`{"seq":3,"time":"2026-12-20T10:02:00Z","kind":"alert","type":"REVERSE_SHELL","severity":"critical","comm":"bash","excluded":true}`,
		`{"seq":4,"time":"2026-12-20T10:03:00Z","kind":"event","type":"exec","comm":"ls"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Summarize(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 4 || rep.Kinds["alert"] != 3 || rep.Kinds["event"] != 1 {
		t.Fatalf("kinds: %+v", rep)
	}
	if rep.Excluded != 1 || rep.Severities["high"] != 2 || rep.Severities["critical"] != 1 {
		t.Fatalf("severities/excluded: %+v", rep)
	}
	if len(rep.TopRules) != 2 || rep.TopRules[0].Name != "EXEC_FROM_TMP" || rep.TopRules[0].Count != 2 {
		t.Fatalf("top rules: %+v", rep.TopRules)
	}
	if rep.TopComms[0].Name != "evil" || rep.TopComms[0].Count != 2 {
		t.Fatalf("top comms: %+v", rep.TopComms)
	}
	if rep.Oldest == nil || rep.Newest == nil || !rep.Newest.After(*rep.Oldest) {
		t.Fatalf("span: %v..%v", rep.Oldest, rep.Newest)
	}

	// Missing file is an error.
	if _, err := Summarize(filepath.Join(dir, "nope.ndjson"), 10); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestContainerFilter(t *testing.T) {
	s, _ := New(Config{Max: 10})
	web := &event.Containment{ID: "0123456789abcdef", Name: "web", Image: "nginx:1"}
	for _, c := range []*event.Containment{nil, web, {ID: "fedcba9876543210", Name: "db"}} {
		s.AppendEvent(&event.Exec{Header: event.Header{Type: event.TypeExec, PID: 1, Container: c}, Filename: "/bin/x"})
	}
	for f, want := range map[string]int{"": 3, "host": 1, "any": 2, "web": 1, "nginx": 1, "0123456789abcdef": 1, "nope": 0} {
		if got := s.Query(Filter{Container: f}).Matched; got != want {
			t.Errorf("%q: %d, want %d", f, got, want)
		}
	}
	if got := s.Query(Filter{Text: "nginx:1"}).Matched; got != 1 {
		t.Errorf("text search: %d", got)
	}
	if cs := s.Stats().Containers; len(cs) != 2 || cs[0].Name != "db" {
		t.Errorf("containers = %+v", cs)
	}
}
