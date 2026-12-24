package timeline

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/localauth"
)

type fakeAuth struct{ gone bool }

func (f *fakeAuth) Authenticate(n, p string) (string, error) {
	if n != "boss" {
		return "", localauth.ErrNotOwner
	}
	if p != "good" {
		return "", localauth.ErrCredentials
	}
	return n, nil
}
func (f *fakeAuth) Allowed(n string) bool { return n == "boss" && !f.gone }
func (f *fakeAuth) Exists(n string) bool  { return n == "boss" || n == "bob" }

func TestConsoleAuth(t *testing.T) {
	st, _ := New(Config{Max: 100})
	fa := &fakeAuth{}
	g := newAuthGate(fa, st)
	now := time.Now()
	g.now = func() time.Time { return now }
	srv := NewServer(st, "127.0.0.1:0", Options{Auth: fa})
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", g.handleLogin)
	mux.HandleFunc("/api/logout", g.handleLogout)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	gate := secure(g.require(mux), hostAllower("127.0.0.1:0", ""))

	do := func(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		r.Header.Set("X-Perch", "1")
		r.Header.Set(sessionHeader, token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	login := func(user, pass string) (int, string) {
		w := do(gate, "POST", "/api/login", "", `{"username":"`+user+`","password":"`+pass+`"}`)
		var d struct{ Token string }
		json.Unmarshal(w.Body.Bytes(), &d)
		return w.Code, d.Token
	}

	// The real server: every route but the page and the probe is closed.
	for _, p := range []string{"/api/events", "/api/stats", "/api/processes", "/api/connections", "/api/exclusions",
		"/api/exclusions/delete", "/api/suggestions", "/api/deps", "/api/vulns", "/api/browser", "/api/hosts", "/api/series",
		"/api/query", "/api/perf", "/api/attention", "/api/export", "/api/signatures", "/api/settings", "/api/restart", "/api/logout", "/metrics", "//api/events", "/api/login/../events", "/nope"} {
		for _, m := range []string{"GET", "POST"} {
			if w := do(srv.srv.Handler, m, p, "bogus", "{}"); w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s = %d", m, p, w.Code)
			}
		}
	}
	for _, p := range []string{"/", "/app.js", "/style.css", "/logo.svg", "/icon.svg"} {
		if w := do(srv.srv.Handler, "GET", p, "", ""); w.Code != http.StatusOK {
			t.Errorf("%s = %d", p, w.Code)
		}
	}
	if b := do(srv.srv.Handler, "GET", "/healthz", "", "").Body.String(); strings.Contains(b, "version") {
		t.Errorf("healthz says too much: %s", b)
	}

	if c, _ := login("bob", "good"); c != http.StatusForbidden {
		t.Errorf("other user = %d", c)
	}
	code, tok := login("boss", "good")
	if code != 200 || len(tok) < 20 {
		t.Fatalf("login = %d %q", code, tok)
	}
	ok := func(tok string) bool { return do(gate, "GET", "/api/x", tok, "").Code == 200 }
	if !ok(tok) || ok(tok+"x") || ok("") {
		t.Fatal("token check")
	}

	// Idle timeout, extended by use, up to the maximum.
	now = now.Add(sessionIdle - time.Second)
	if !ok(tok) {
		t.Fatal("expired early")
	}
	now = now.Add(sessionIdle)
	if ok(tok) {
		t.Fatal("idle session alive")
	}
	_, tok = login("boss", "good")
	for range int(sessionMax/(20*time.Minute)) - 1 {
		now = now.Add(20 * time.Minute)
		if !ok(tok) {
			t.Fatal("active session expired")
		}
	}
	now = now.Add(20 * time.Minute)
	if ok(tok) {
		t.Fatal("session outlived its maximum")
	}

	// What the page asks by itself does not count as use.
	_, tok = login("boss", "good")
	background := func() int {
		r := httptest.NewRequest("GET", "http://127.0.0.1/api/x", nil)
		r.Header.Set(sessionHeader, tok)
		r.Header.Set(backgroundHeader, "1")
		w := httptest.NewRecorder()
		gate.ServeHTTP(w, r)
		return w.Code
	}
	now = now.Add(sessionIdle - time.Second)
	if c := background(); c != http.StatusOK {
		t.Fatalf("background request = %d", c)
	}
	now = now.Add(time.Second)
	if c := background(); c != http.StatusUnauthorized {
		t.Fatalf("background requests kept the session alive: %d", c)
	}

	// Logout, and losing access.
	_, tok = login("boss", "good")
	do(gate, "POST", "/api/logout", tok, "")
	if ok(tok) {
		t.Fatal("session alive after logout")
	}
	_, tok = login("boss", "good")
	fa.gone = true
	now = now.Add(accessRecheck)
	if ok(tok) {
		t.Fatal("session alive without access")
	}
	fa.gone = false

	// Attempts with other accounts are paused, but do not lock the owner out.
	for i := range maxFailures + 1 {
		if c, _ := login("user"+string(rune('a'+i)), "bad"); (c == http.StatusTooManyRequests) != (i == maxFailures) {
			t.Fatalf("attempt %d with another account = %d", i, c)
		}
	}
	if c, _ := login("boss", "good"); c != 200 {
		t.Fatalf("owner locked out: %d", c)
	}

	// Repeated failures pause the account, even with the right password.
	for range maxFailures {
		if c, _ := login("boss", "bad"); c != http.StatusForbidden {
			t.Fatalf("failure = %d", c)
		}
	}
	if c, _ := login("boss", "good"); c != http.StatusTooManyRequests {
		t.Fatalf("not paused: %d", c)
	}
	now = now.Add(failurePause)
	if c, _ := login("boss", "good"); c != 200 {
		t.Fatalf("still paused: %d", c)
	}

	// Sign-ins are on the timeline, without text typed into the wrong field.
	login("hunter2-my-password", "bad")
	for _, r := range st.Query(Filter{Limit: 100}).Records {
		if strings.Contains(string(r.Raw)+r.Summary, "hunter2") {
			t.Errorf("leaked: %s", r.Summary)
		}
	}
	if n := st.Query(Filter{Types: []string{"CONSOLE_LOGIN_FAILED"}}).Matched; n == 0 {
		t.Error("failures not recorded")
	}
}

func TestSessionCap(t *testing.T) {
	g := newAuthGate(&fakeAuth{}, nil)
	for range maxSessions + 10 {
		g.open("boss")
	}
	if len(g.sessions) > maxSessions {
		t.Fatalf("%d sessions", len(g.sessions))
	}
}
