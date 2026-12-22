package timeline

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeSettings struct{ saved, restarts int }

func (f *fakeSettings) View() any { return map[string]string{"path": "/x"} }
func (f *fakeSettings) Save(c map[string]*string) ([]string, error) {
	if _, ok := c["bad"]; ok {
		return nil, errors.New("bad: refused")
	}
	f.saved++
	return []string{`protect: "false" -> "true"`}, nil
}
func (f *fakeSettings) Restart() error { f.restarts++; return nil }

func TestSettingsAPI(t *testing.T) {
	st, _ := New(Config{Max: 10})
	fs := &fakeSettings{}
	do := func(s *Server, method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		r.Header.Set("X-Perch", "1")
		r.Header.Set(sessionHeader, token)
		w := httptest.NewRecorder()
		s.srv.Handler.ServeHTTP(w, r)
		return w
	}

	// Without sign-in anyone local could reach it: read-only.
	open := NewServer(st, "127.0.0.1:0", Options{Settings: fs})
	if w := do(open, "GET", "/api/settings", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"writable":false`) {
		t.Errorf("read: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{"/api/settings", "/api/restart"} {
		if w := do(open, "POST", p, "", `{"set":{"protect":"true"}}`); w.Code != http.StatusForbidden {
			t.Errorf("%s without sign-in = %d", p, w.Code)
		}
	}

	s := NewServer(st, "127.0.0.1:0", Options{Settings: fs, Auth: &fakeAuth{}})
	if w := do(s, "POST", "/api/settings", "x", `{"set":{"protect":"true"}}`); w.Code != http.StatusUnauthorized {
		t.Errorf("without a session = %d", w.Code)
	}
	if fs.saved+fs.restarts != 0 {
		t.Fatal("changed without permission")
	}
	tok := s.gate.open("boss")
	if w := do(s, "POST", "/api/settings", tok, `{"set":{"bad":null}}`); w.Code != http.StatusBadRequest {
		t.Errorf("bad value = %d", w.Code)
	}
	if w := do(s, "GET", "/api/restart", tok, ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET restart = %d", w.Code)
	}
	if do(s, "POST", "/api/settings", tok, `{"set":{"protect":"true"}}`).Code != 200 || do(s, "POST", "/api/restart", tok, "{}").Code != 200 || fs.saved != 1 || fs.restarts != 1 {
		t.Errorf("signed in: %+v", fs)
	}
	r := st.Query(Filter{Types: []string{"CONSOLE_SETTINGS_CHANGED"}}).Records
	if len(r) != 1 || !strings.Contains(r[0].Summary, "boss changed settings: protect") {
		t.Errorf("audit: %+v", r)
	}
}
