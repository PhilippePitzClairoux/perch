package timeline

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/localauth"
)

// Authenticator decides who may use the console.
type Authenticator interface {
	// Authenticate returns the account name, or one of localauth's errors.
	Authenticate(name, password string) (string, error)
	// IsAdmin is rechecked during a session.
	IsAdmin(name string) bool
	Exists(name string) bool
}

// sessionHeader carries the session token. A cookie would not do: browsers
// send cookies to every port of a host, so any local user's web server on
// 127.0.0.1 could collect it.
const sessionHeader = "X-Perch-Session"

const (
	sessionIdle   = 30 * time.Minute
	sessionMax    = 12 * time.Hour
	adminRecheck  = time.Minute
	maxSessions   = 64
	maxFailures   = 5 // per account name, before a pause
	failurePause  = 30 * time.Second
	maxTracked    = 1024 // account names with recent failures
	maxConcurrent = 4    // password checks at once
)

// publicPaths are served without a session: the page itself, which holds no
// data, and the liveness probe. Everything else needs one.
var publicPaths = map[string]bool{
	"/": true, "/index.html": true, "/app.js": true, "/style.css": true,
	"/healthz": true, "/api/login": true,
}

var (
	metaLogin = detect.Meta{ID: "CONSOLE_LOGIN", Name: "Administrator signed in to the perch console",
		Severity: detect.SevInfo}
	metaLoginFailed = detect.Meta{ID: "CONSOLE_LOGIN_FAILED", Name: "Failed sign-in to the perch console",
		Severity: detect.SevMedium, MITRE: []string{"T1110"}}
)

type session struct {
	user                   string
	created, used, checked time.Time
}

type failures struct {
	n    int
	last time.Time
}

type authGate struct {
	auth  Authenticator
	store *Store
	now   func() time.Time
	slots chan struct{}

	mu       sync.Mutex
	sessions map[[sha256.Size]byte]*session // by token hash
	failed   map[string]failures            // by lowercased account name
}

func newAuthGate(a Authenticator, store *Store) *authGate {
	return &authGate{auth: a, store: store, now: time.Now, slots: make(chan struct{}, maxConcurrent),
		sessions: map[[sha256.Size]byte]*session{}, failed: map[string]failures{}}
}

// require lets only public paths and requests with a live session through.
func (g *authGate) require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !publicPaths[r.URL.Path] && !g.valid(r.Header.Get(sessionHeader)) {
			http.Error(w, "sign in required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (g *authGate) valid(token string) bool {
	if token == "" {
		return false
	}
	key, now := sha256.Sum256([]byte(token)), g.now()
	g.mu.Lock()
	s, ok := g.sessions[key]
	if ok && expired(s, now) {
		delete(g.sessions, key)
		ok = false
	}
	if !ok {
		g.mu.Unlock()
		return false
	}
	s.used = now
	name, recheck := s.user, now.Sub(s.checked) >= adminRecheck
	if recheck {
		s.checked = now
	}
	g.mu.Unlock()
	// Looked up without the lock: it may ask a directory server.
	if recheck && !g.auth.IsAdmin(name) {
		g.mu.Lock()
		delete(g.sessions, key)
		g.mu.Unlock()
		return false
	}
	return true
}

func expired(s *session, now time.Time) bool {
	return now.Sub(s.used) >= sessionIdle || now.Sub(s.created) >= sessionMax
}

func (g *authGate) open(name string) string {
	token := rand.Text()
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	var oldest [sha256.Size]byte
	var oldestUsed time.Time
	for k, s := range g.sessions {
		if expired(s, now) {
			delete(g.sessions, k)
		} else if oldestUsed.IsZero() || s.used.Before(oldestUsed) {
			oldest, oldestUsed = k, s.used
		}
	}
	if len(g.sessions) >= maxSessions {
		delete(g.sessions, oldest)
	}
	g.sessions[sha256.Sum256([]byte(token))] = &session{user: name, created: now, used: now, checked: now}
	return token
}

// paused reports whether name has failed too often recently.
func (g *authGate) paused(name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	f := g.failed[name]
	return f.n >= maxFailures && g.now().Sub(f.last) < failurePause
}

func (g *authGate) fail(name string) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	f := g.failed[name]
	if now.Sub(f.last) >= failurePause {
		f.n = 0
	}
	f.n, f.last = f.n+1, now
	if len(g.failed) >= maxTracked {
		for k, v := range g.failed {
			if now.Sub(v.last) >= failurePause {
				delete(g.failed, k)
			}
		}
		if len(g.failed) >= maxTracked {
			return
		}
	}
	g.failed[name] = f
}

func (g *authGate) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// Hashed names keep an oversized or secret-looking entry out of memory.
	sum := sha256.Sum256([]byte(strings.ToLower(req.Username)))
	key := hex.EncodeToString(sum[:])
	if g.paused(key) {
		http.Error(w, "too many failed attempts; try again in 30 seconds", http.StatusTooManyRequests)
		return
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		http.Error(w, "too many sign-ins in progress; try again shortly", http.StatusTooManyRequests)
		return
	}
	name, err := g.auth.Authenticate(req.Username, req.Password)
	if err != nil {
		g.fail(key)
		// People type passwords into the username field: only name real accounts.
		who := "an unknown account"
		if g.auth.Exists(req.Username) {
			who = req.Username
		}
		g.record(metaLoginFailed, "failed console sign-in as "+who+": "+err.Error())
		slog.Warn("console sign-in failed", "account", who, "reason", err)
		code := http.StatusForbidden
		if errors.Is(err, localauth.ErrUnavailable) {
			code = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), code)
		return
	}
	g.mu.Lock()
	delete(g.failed, key)
	g.mu.Unlock()
	g.record(metaLogin, name+" signed in to the console")
	slog.Info("console sign-in", "account", name)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]string{"token": g.open(name), "user": name})
}

func (g *authGate) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	g.mu.Lock()
	delete(g.sessions, sha256.Sum256([]byte(r.Header.Get(sessionHeader))))
	g.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (g *authGate) record(m detect.Meta, msg string) {
	g.store.AppendAlert(detect.Alert{Time: g.now(), Rule: m, Severity: m.Severity, Message: msg, Comm: "perch"})
}
