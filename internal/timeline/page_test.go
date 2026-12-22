package timeline

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPageVersion(t *testing.T) {
	st, err := New(Config{Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := NewServer(st, "127.0.0.1:0", Options{}).srv.Handler
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil))
		return w
	}
	page := get("/")
	for _, f := range []string{"app.js", "style.css"} {
		if !strings.Contains(page.Body.String(), `"`+f+"?v="+pageVersion+`"`) {
			t.Errorf("%s is named without its version", f)
		}
		if w := get("/" + f + "?v=" + pageVersion); w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Errorf("%s: %d", f, w.Code)
		}
	}
	for _, p := range []string{"/", "/app.js", "/api/stats"} {
		if h := get(p).Header(); h.Get("X-Perch-Page") != pageVersion || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %v", p, h)
		}
	}
}
