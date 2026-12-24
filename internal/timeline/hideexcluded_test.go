package timeline

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Hidden alerts must not use up the limit: the last 1000 alerts are those
// that can be seen, however many excluded ones came since.
func TestExcludedDoNotCount(t *testing.T) {
	for name, cfg := range map[string]Config{"database": {Dir: t.TempDir()}, "memory": {Max: 10000}} {
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		add := func(n int, excluded bool) {
			for range n {
				s.append(Record{Time: time.Now(), Kind: KindAlert, Type: "X", Severity: "info", PID: 1, Excluded: excluded})
				s.append(Record{Time: time.Now(), Kind: KindEvent, Type: "exec", PID: 1})
			}
		}
		add(1200, false)
		add(1500, true)
		h := NewServer(s, "127.0.0.1:0", Options{}).srv.Handler
		get := func(path string) string {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil))
			return w.Body.String()
		}
		for _, order := range []string{"", "&sort=severity&order=desc"} {
			var res Result
			json.Unmarshal([]byte(get("/api/events?min_severity=info&limit=1000&excluded=0"+order)), &res)
			if len(res.Records) != 1000 || res.Matched != 1200 {
				t.Fatalf("%s%s: %d records of %d matches, want 1000 of 1200", name, order, len(res.Records), res.Matched)
			}
			if r := res.Records[0]; r.Excluded || r.Seq != 2399 && r.Seq != 2398 {
				t.Errorf("%s%s: the first one is %d (excluded: %v)", name, order, r.Seq, r.Excluded)
			}
			json.Unmarshal([]byte(get("/api/events?min_severity=info&limit=1000"+order)), &res)
			if len(res.Records) != 1000 || res.Matched != 2700 || !res.Records[0].Excluded {
				t.Errorf("%s%s: without excluded=0: %d records of %d", name, order, len(res.Records), res.Matched)
			}
		}
		if n := strings.Count(get("/api/export?format=ndjson&kind=alert&excluded=0"), "\n"); n != 1200 {
			t.Errorf("%s: exported %d alerts, want 1200", name, n)
		}
	}
}
