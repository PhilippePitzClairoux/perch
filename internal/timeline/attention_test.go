package timeline

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/perch/perch/internal/deps"
)

func TestAttention(t *testing.T) {
	srv := NewServer(nil, "127.0.0.1:0", Options{})
	srv.vulnRep = &deps.VulnReport{Summary: map[string]int{"critical": 2, "low": 9}}
	w := httptest.NewRecorder()
	srv.srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1/api/attention", nil))
	var got map[string]Attention
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("status %d, %v", w.Code, err)
	}
	if got["deps"].Count != 2 || got["signatures"].Count != 0 || got["perf"].Count != 0 || got["apps"].Count != 0 || got["incidents"].Count != 0 || len(got) != 5 {
		t.Errorf("got %+v", got)
	}
}
