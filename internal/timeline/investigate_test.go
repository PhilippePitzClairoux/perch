package timeline

import (
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/investigate"
)

// TestInvestigateSearches checks the queries in the steps for alerts.
func TestInvestigateSearches(t *testing.T) {
	code, value := regexp.MustCompile("`search ([^`]*)`"), regexp.MustCompile(`\{[a-z_]+\}`)
	n := 0
	for _, k := range investigate.Keys() {
		for _, s := range investigate.Steps(k, nil, nil) {
			for _, m := range code.FindAllStringSubmatch(s, -1) {
				n++
				q := value.ReplaceAllStringFunc(m[1], func(v string) string {
					if strings.HasSuffix(v, "id}") || v == "{dst_port}" {
						return `"12"`
					}
					return `"/a b"`
				})
				if _, err := parseQuery(strings.ReplaceAll(q, "NUMBER", "1"), time.Now()); err != nil {
					t.Errorf("%s: %v: %s", k, err, q)
				}
			}
		}
	}
	if n < 100 {
		t.Errorf("only %d searches", n)
	}
	srv := NewServer(nil, "127.0.0.1:0", Options{})
	for _, id := range []string{"REVERSE_SHELL", "GONE&mitre=T1110.001"} {
		w := httptest.NewRecorder()
		srv.handleRule(w, httptest.NewRequest("GET", "/api/rule?id="+id, nil))
		var r struct{ Investigate []string }
		if json.Unmarshal(w.Body.Bytes(), &r); len(r.Investigate) < 3 {
			t.Errorf("%s: %s", id, w.Body)
		}
	}
}
