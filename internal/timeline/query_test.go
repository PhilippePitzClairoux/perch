package timeline

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
)

func newQueryServer(t *testing.T) *Server {
	t.Helper()
	st, err := New(Config{Dir: filepath.Join(t.TempDir(), "db"), Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for i := 0; i < 10; i++ {
		st.AppendEvent(mkEvent(uint32(1000+i), "curl", "/usr/bin/curl"))
	}
	st.AppendAlert(detect.Alert{
		Time: time.Now(), Rule: detect.Meta{ID: "EXEC_FROM_TMP"},
		Severity: detect.SevHigh, PID: 9, Comm: "evil", Message: "bad",
	})
	return NewServer(st, "", Options{})
}

func runQuery(t *testing.T, srv *Server, sql string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/query", strings.NewReader(`{"sql":`+jsonStr(sql)+`}`))
	rr := httptest.NewRecorder()
	srv.handleQuery(rr, req)
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %q: %v (body=%s)", sql, err, rr.Body.String())
	}
	return out
}

func jsonStr(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestHandleQueryEvents(t *testing.T) {
	srv := newQueryServer(t)
	out := runQuery(t, srv, "SELECT kind, count(*) c FROM events GROUP BY kind ORDER BY c DESC")
	if out["error"] != nil {
		t.Fatalf("unexpected error: %v", out["error"])
	}
	rows, _ := out["rows"].([]any)
	if len(rows) != 2 {
		t.Fatalf("expected 2 kinds (event, alert), got %d: %v", len(rows), rows)
	}
	// newest-first default aside, the event kind should dominate (10 vs 1)
	top, _ := rows[0].([]any)
	if top[0] != "event" {
		t.Fatalf("top kind = %v, want event", top[0])
	}
}

func TestHandleQueryInventoryTablesExist(t *testing.T) {
	srv := newQueryServer(t)
	// syncQueryTables must create the snapshot tables even when empty.
	for _, tbl := range []string{"packages", "images", "vulns"} {
		out := runQuery(t, srv, "SELECT count(*) FROM "+tbl)
		if out["error"] != nil {
			t.Fatalf("table %q not queryable: %v", tbl, out["error"])
		}
	}
}

func TestHandleQueryErrorsReported(t *testing.T) {
	srv := newQueryServer(t)
	if out := runQuery(t, srv, "DELETE FROM events"); out["error"] == nil {
		t.Fatal("expected non-SELECT to be rejected")
	}
	if out := runQuery(t, srv, "SELECT * FROM nonexistent_table"); out["error"] == nil {
		t.Fatal("expected a SQL error for an unknown table")
	}
}

func TestQuerySQLWithoutStore(t *testing.T) {
	// A memory-only store (no Dir) cannot answer SQL.
	st, _ := New(Config{Max: 10})
	defer st.Close()
	if _, err := st.QuerySQL("SELECT 1", 10); err == nil {
		t.Fatal("expected an error without the database store")
	}
}

func httpGet(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// TestServerServesConsole starts the real HTTP server and checks that the
// embedded console assets and the /api/query route are served end-to-end.
func TestServerServesConsole(t *testing.T) {
	srv := newQueryServer(t)
	srv.addr = "127.0.0.1:0"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + addr

	idx := httpGet(t, base+"/")
	if strings.Contains(idx, "SQL console") {
		t.Fatal("index.html still contains the removed SQL console")
	}
	if !strings.Contains(idx, "chartVulnTrend") {
		t.Fatal("index.html missing the vulnerabilities-over-time chart")
	}
	if !strings.Contains(idx, "vulnModal") {
		t.Fatal("index.html missing the vulnerability drill-down modal")
	}
	js := httpGet(t, base+"/app.js")
	if !strings.Contains(js, "renderSqlCharts") {
		t.Fatal("app.js not served with the SQL-powered charts")
	}
	if !strings.Contains(js, "renderVulnTrend") {
		t.Fatal("app.js missing the vulnerabilities-over-time logic")
	}
	if !strings.Contains(js, "openVulnDetail") {
		t.Fatal("app.js missing the vulnerability drill-down logic")
	}
	req, _ := http.NewRequest("POST", base+"/api/query",
		strings.NewReader(`{"sql":"SELECT kind, count(*) c FROM events GROUP BY kind"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Perch", "1") // CSRF guard requires this on POST
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	if out["columns"] == nil || out["error"] != nil {
		t.Fatalf("/api/query over HTTP failed: %v", out)
	}
}
