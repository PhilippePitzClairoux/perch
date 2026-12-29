package timeline

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perch/perch/internal/apps"
)

func TestAppsAPI(t *testing.T) {
	st, err := New(Config{Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	call := func(m *apps.Manager, method, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "http://127.0.0.1/api/apps", strings.NewReader(body))
		r.Header.Set("X-Perch", "1")
		NewServer(st, "127.0.0.1:0", Options{Apps: m}).srv.Handler.ServeHTTP(w, r)
		return w
	}
	if w := call(nil, http.MethodGet, ""); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"apps":[],"enabled":false}` {
		t.Errorf("turned off: %d %s", w.Code, w.Body)
	}
	if w := call(nil, http.MethodPost, `{"key":"x","what":"accept"}`); w.Code != http.StatusServiceUnavailable {
		t.Errorf("answer when turned off: %d", w.Code)
	}
	m := apps.New(apps.Config{File: filepath.Join(t.TempDir(), "apps.json.gz")})
	for _, body := range []string{`{"key":"x","what":"accept"}`, `{"colour":"red"}`} {
		if w := call(m, http.MethodPost, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
}
