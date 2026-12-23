package timeline

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/perch/perch/internal/perfmon"
)

func TestPerfAPI(t *testing.T) {
	get := func(opt Options) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/perf", nil)
		r.Host = "127.0.0.1"
		NewServer(nil, "127.0.0.1:0", opt).srv.Handler.ServeHTTP(w, r)
		return w
	}
	if w := get(Options{}); w.Code != 404 {
		t.Errorf("without a monitor: status %d, want 404", w.Code)
	}
	w := get(Options{Perf: perfmon.New(perfmon.Config{})})
	var d map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil || w.Code != 200 {
		t.Fatalf("status %d, %v", w.Code, err)
	}
	for _, k := range []string{"process", "bpf", "history", "db"} {
		if d[k] == nil {
			t.Errorf("no %q in %s", k, w.Body)
		}
	}
}
