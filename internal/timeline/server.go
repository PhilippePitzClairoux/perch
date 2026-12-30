package timeline

import (
	"cmp"
	"context"
	"crypto/tls"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/apps"
	"github.com/perch/perch/internal/browser"
	"github.com/perch/perch/internal/deps"
	"github.com/perch/perch/internal/exclude"
	"github.com/perch/perch/internal/incident"
	"github.com/perch/perch/internal/netmon"
	"github.com/perch/perch/internal/perfmon"
	"github.com/perch/perch/internal/sigstatus"
	"github.com/perch/perch/internal/suggest"
	"github.com/perch/perch/internal/sysmon"
	"github.com/perch/perch/internal/version"
)

//go:embed web/*
var webFS embed.FS

// Options configures optional, write-capable features of the server.
type Options struct {
	Name           string           // host name that leads to this server, besides its address (optional)
	Cert           *tls.Certificate // serve HTTPS with it; nil means HTTP
	ExclusionsPath string           // enables the exclusion-management API when non-empty
	TimelinePath   string           // timeline NDJSON path, mined for exclusion suggestions
	DismissedPath  string           // cleared-suggestions store (default <exclusions-dir>/suggest-dismissed.json)
	SuggestMin     int              // minimum repeat count for a suggestion (default 10)
	Net            *netmon.Registry // foreign-host registry for /api/hosts (optional)
	DepsPath       string           // dependency-inventory cache path; persisted across restarts when set
	VulnHistPath   string           // vulnerability-count history path; persisted across restarts when set

	// VulnScan enables periodic container-image / package vulnerability scanning
	// in the background, persisted alongside the inventory.
	VulnScan bool
	// VulnScanHost additionally scans the host's own package database.
	VulnScanHost bool
	// VulnInterval is how often the background scan runs (default 6h).
	VulnInterval time.Duration
	// TrivyPath overrides the trivy binary location (default: "trivy" on PATH).
	// trivy is used only to produce an image SBOM; OSV does the matching.
	TrivyPath string
	// VulnAllowPull lets trivy's SBOM step pull an image from a remote registry
	// when it is not in a local store. Off by default: only images already
	// present on the host are scanned.
	VulnAllowPull bool
	// VulnNative forces perch's pure-Go container-socket extractor for images
	// instead of using trivy for the SBOM. OSV is always the matcher; the
	// offline index it keeps in <DepsPath dir>/vulndb is synced on first use and
	// when it goes stale.
	VulnNative bool
	// VulnComposeRoot, when non-empty, makes the background scan also discover
	// docker-compose files under this directory and scan each service passively
	// (build-context lockfiles + already-local referenced images; never builds
	// or pulls). Empty disables compose scanning.
	VulnComposeRoot string
	// VulnEcosystems overrides the OSV ecosystems synced in native mode
	// (default Debian, Ubuntu, Alpine).
	VulnEcosystems []string

	// BrowserTrack enables the browsing-history view: perch reads the users'
	// browser history databases and serves the visited URLs at /api/browser.
	// Off by default because browsing history is sensitive personal data.
	BrowserTrack bool
	// DNS tells that DNS lookups are being recorded.
	DNS bool
	// BrowserPath persists the last browsing-history snapshot across restarts
	// (default <state-dir>/browser.json). The file is written 0600.
	BrowserPath string

	// OnExclusionsChanged, if set, is called after any successful write to the
	// exclusions file (add, delete, or consolidate) so the running monitor can
	// reload immediately instead of waiting for its periodic mtime poll.
	OnExclusionsChanged func()

	// Signatures reports the loaded detection signatures at /api/signatures.
	Signatures *sigstatus.Tracker

	// Perf measures what perch itself costs, for /api/perf.
	Perf *perfmon.Monitor

	// Auth, if set, makes everything but the login page require a session.
	Auth Authenticator

	// Settings, if set, serves perch's configuration at /api/settings.
	Settings Settings

	// Incidents combines alerts, for /api/incidents (optional).
	Incidents *incident.Tracker

	// Network has the records of other devices (optional).
	Network Network

	// Apps lists the applications for /api/apps (optional).
	Apps *apps.Manager
}

// exclusionsChanged notifies the monitor that the exclusions file was written,
// so it reloads right away. Safe when the hook is nil.
func (s *Server) exclusionsChanged() {
	if s.opt.OnExclusionsChanged != nil {
		s.opt.OnExclusionsChanged()
	}
}

// Server exposes the timeline over a local HTTP API and GUI.
type Server struct {
	store *Store
	srv   *http.Server
	addr  string
	opt   Options
	gate  *authGate // nil without sign-in

	depsMu    sync.Mutex
	depsCache deps.Inventory
	depsAt    time.Time

	vulnMu   sync.Mutex
	vulnRep  *deps.VulnReport // most recent vulnerability scan (nil until first scan)
	vulnHist []vulnHistPoint  // time-series of scan totals, for the Trends graph

	browserMu  sync.Mutex
	browserRep browser.Report
	browserAt  time.Time

	queryTablesMu sync.Mutex
	queryTablesAt time.Time

	startedAt time.Time
}

// browserTTL bounds how often /api/browser re-reads the browser history DBs.
const browserTTL = 60 * time.Second

// depsTTL bounds how often /api/deps re-inventories the host.
const depsTTL = 30 * time.Second

// maxVulnHist caps how many past scan totals are kept for the Trends graph.
const maxVulnHist = 5000

// vulnHistPoint is one scan's vulnerability totals at a point in time. The
// series is persisted so the Trends graph survives restarts.
type vulnHistPoint struct {
	At      time.Time      `json:"at"`
	Total   int            `json:"total"`
	Summary map[string]int `json:"summary"` // counts by severity
}

// NewServer builds a server bound to addr (e.g. 127.0.0.1:7117). It does not
// start listening until Start is called.
func NewServer(store *Store, addr string, opt Options) *Server {
	if opt.SuggestMin <= 0 {
		opt.SuggestMin = 10
	}
	mux := http.NewServeMux()
	var handler http.Handler = mux
	var gate *authGate
	if opt.Auth != nil {
		gate = newAuthGate(opt.Auth, store)
		mux.HandleFunc("/api/login", gate.handleLogin)
		mux.HandleFunc("/api/logout", gate.handleLogout)
		handler = gate.require(mux)
	}
	s := &Server{store: store, addr: addr, opt: opt, gate: gate, startedAt: time.Now(), srv: &http.Server{
		Handler:           secure(handler, hostAllower(opt.Name)),
		ReadHeaderTimeout: 10 * time.Second,
	}}
	// Show the last inventory immediately after a restart; it refreshes on the
	// next request once older than depsTTL.
	if inv, ok := deps.Load(opt.DepsPath); ok {
		s.depsCache, s.depsAt = inv, inv.Collected
		s.vulnRep = inv.Vulns // show the last scan immediately after a restart
	}
	if opt.VulnHistPath != "" {
		if hist, ok := loadVulnHist(opt.VulnHistPath); ok {
			s.vulnHist = hist
		}
	}
	if opt.BrowserTrack {
		if rep, ok := browser.Load(opt.BrowserPath); ok {
			s.browserRep, s.browserAt = rep, rep.Collected
		}
	}
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/fields", s.handleFields)
	mux.HandleFunc("/api/values", s.handleValues)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/processes", s.handleProcesses)
	mux.HandleFunc("/api/connections", s.handleConnections)
	mux.HandleFunc("/api/exclusions", s.handleExclusions)
	mux.HandleFunc("/api/exclusions/delete", s.handleExclusionDelete)
	mux.HandleFunc("/api/exclusions/common", s.handleCommon)
	mux.HandleFunc("/api/exclusions/bundles", s.handleBundles)
	mux.HandleFunc("/api/exclusions/bundle", s.handleBundleApply)
	mux.HandleFunc("/api/suggestions", s.handleSuggestions)
	mux.HandleFunc("/api/suggestions/dismiss", s.handleSuggestionDismiss)
	mux.HandleFunc("/api/deps", s.handleDeps)
	mux.HandleFunc("/api/vulns", s.handleVulns)
	mux.HandleFunc("/api/vulns/history", s.handleVulnHistory)
	mux.HandleFunc("/api/browser", s.handleBrowser)
	mux.HandleFunc("/api/hosts", s.handleHosts)
	mux.HandleFunc("/api/apps", s.handleApps)
	mux.HandleFunc("/api/incidents", s.handleIncidents)
	mux.HandleFunc("/api/devices", s.handleDevices)
	mux.HandleFunc("/api/dns", s.handleDNS)
	mux.HandleFunc("/api/signatures", s.handleSignatures)
	mux.HandleFunc("/api/rule", s.handleRule)
	mux.HandleFunc("/api/settings", s.handleSettings)
	mux.HandleFunc("/api/restart", s.handleRestart)
	mux.HandleFunc("/api/perf", s.handlePerf)
	mux.HandleFunc("/api/attention", s.handleAttention)
	mux.HandleFunc("/api/series", s.handleSeries)
	mux.HandleFunc("/api/query", s.handleQuery)
	mux.HandleFunc("/api/export", s.handleExport)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.Handle("/", pageHandler())
	return s
}

// secure adds hardening headers, limits reads to GET/HEAD, and admits a
// mutation (POST) only when it carries the custom X-Perch header and, if
// an Origin is present, that Origin is same-origin. A cross-site page cannot
// set a custom header on a "simple" request without a CORS preflight this
// server never grants, so this blocks CSRF and DNS-rebinding writes while the
// bind stays loopback-only. The data is sensitive and root-owned.
func secure(h http.Handler, hostOK func(string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Perch-Page", pageVersion) // see app.js
		// Reject any request whose Host is not the loopback name we serve. A
		// GET carries no custom header, so without this a malicious web page the
		// operator visits could use DNS rebinding (resolve its own domain to
		// 127.0.0.1) and read this server's sensitive, root-owned telemetry from
		// the browser. Pinning Host to loopback defeats that, since the browser
		// sends the attacker's domain in Host.
		if !hostOK(r.Host) {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
		case http.MethodPost:
			if r.Header.Get("X-Perch") == "" {
				http.Error(w, "missing X-Perch header", http.StatusForbidden)
				return
			}
			if o := r.Header.Get("Origin"); o != "" && !sameOrigin(o, r.Host) {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// hostAllower returns a predicate that accepts a request Host only when it
// names this computer, or is ownName, if set. This is the anti-DNS-rebinding
// check: a rebound request arrives with the attacker's domain in Host. ownName
// must be fixed in the hosts file, or an attacker on the network could answer
// for it.
func hostAllower(ownName string) func(string) bool {
	return func(h string) bool {
		name := h
		if hh, _, e := net.SplitHostPort(h); e == nil {
			name = hh
		}
		if name == "" || strings.EqualFold(name, "localhost") || ownName != "" && strings.EqualFold(name, ownName) {
			return true // empty: a HTTP/1.0 request without a Host header
		}
		ip := net.ParseIP(name)
		return ip != nil && ip.IsLoopback()
	}
}

// sameOrigin reports whether an Origin header matches the request's own Host.
func sameOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Host == host
}

// Start begins serving in a goroutine and stops when ctx is cancelled.
// It returns the resolved address (useful when addr uses :0).
func (s *Server) Start(ctx context.Context) (string, error) {
	ln, err := listen(s.addr)
	if err != nil {
		return "", err
	}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.srv.Shutdown(sh)
	}()
	go func() {
		var err error
		if s.opt.Cert != nil {
			err = serveTLS(s.srv, ln, s.opt.Cert, hostAllower(s.opt.Name))
		} else {
			err = s.srv.Serve(ln)
		}
		if !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			slog.Error("the web console stopped", "err", err)
		}
	}()
	if s.opt.VulnScan {
		go s.vulnLoop(ctx)
	}
	return ln.Addr().String(), nil
}

// vulnLoop runs vulnerability scans in the background: once shortly after
// startup (unless a fresh persisted scan already exists), then on a fixed
// interval. Each scan's results are cached and persisted with the inventory so
// they survive a restart. Scanning is best-effort; a missing trivy is recorded,
// not fatal.
func (s *Server) vulnLoop(ctx context.Context) {
	interval := s.opt.VulnInterval
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	// Skip the immediate scan when a persisted one is still fresh.
	initial := 20 * time.Second
	s.vulnMu.Lock()
	have := s.vulnRep
	s.vulnMu.Unlock()
	if have != nil && time.Since(have.ScannedAt) < interval {
		initial = interval - time.Since(have.ScannedAt)
	}
	t := time.NewTimer(initial)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.refreshVulns(ctx)
			t.Reset(interval)
		}
	}
}

// vulnCacheDir is where the embedded scanner keeps its OSV index.
func (s *Server) vulnCacheDir() string {
	base := "."
	if s.opt.DepsPath != "" {
		base = filepath.Dir(s.opt.DepsPath)
	}
	return filepath.Join(base, "vulndb")
}

// ensureOSVIndex syncs the OSV database when it is missing or older than a
// week. Best-effort: a failed sync leaves whatever index exists, and the scan
// then reports itself unavailable rather than crashing.
func (s *Server) ensureOSVIndex(ctx context.Context, cacheDir string) {
	if idx, err := deps.LoadOSV(cacheDir); err == nil && time.Since(idx.SyncedAt) < 7*24*time.Hour {
		return
	}
	slog.Info("timeline: syncing OSV vulnerability database", "dir", cacheDir)
	if _, err := deps.SyncOSV(ctx, cacheDir, s.opt.VulnEcosystems, nil); err != nil {
		slog.Warn("timeline: OSV sync failed", "err", err)
	}
}

// refreshVulns re-inventories the host, runs a vulnerability scan, and persists
// both together. Safe to call concurrently with request handlers.
func (s *Server) refreshVulns(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	inv := deps.Collect(cctx, deps.Options{})
	// OSV is always the matcher, so the index must be present regardless of how
	// images are enumerated. trivy (when present and not disabled) is used only
	// as an SBOM producer; VulnNative forces pure-Go image extraction.
	cacheDir := s.vulnCacheDir()
	s.ensureOSVIndex(cctx, cacheDir)
	so := deps.ScanOptions{
		ScanHost:    s.opt.VulnScanHost,
		CacheDir:    cacheDir,
		Native:      s.opt.VulnNative,
		TrivyPath:   s.opt.TrivyPath,
		AllowPull:   s.opt.VulnAllowPull,
		ComposeRoot: s.opt.VulnComposeRoot,
	}
	rep := deps.Scan(cctx, inv, so)
	inv.Vulns = &rep

	s.depsMu.Lock()
	s.depsCache, s.depsAt = inv, inv.Collected
	s.depsMu.Unlock()

	at := rep.ScannedAt
	if at.IsZero() {
		at = time.Now()
	}
	total := 0
	sum := make(map[string]int, len(rep.Summary))
	for k, v := range rep.Summary {
		sum[k] = v
		total += v
	}
	s.vulnMu.Lock()
	s.vulnRep = &rep
	s.vulnHist = append(s.vulnHist, vulnHistPoint{At: at, Total: total, Summary: sum})
	if len(s.vulnHist) > maxVulnHist {
		s.vulnHist = s.vulnHist[len(s.vulnHist)-maxVulnHist:]
	}
	histCopy := append([]vulnHistPoint(nil), s.vulnHist...)
	s.vulnMu.Unlock()

	if err := deps.Save(s.opt.DepsPath, inv); err != nil {
		slog.Warn("timeline: saving vulnerability scan", "err", err)
	}
	if s.opt.VulnHistPath != "" {
		if err := saveVulnHist(s.opt.VulnHistPath, histCopy); err != nil {
			slog.Warn("timeline: saving vulnerability history", "err", err)
		}
	}
	slog.Info("timeline: vulnerability scan complete",
		"available", rep.Available, "targets", len(rep.Targets),
		"critical", rep.Summary["critical"], "high", rep.Summary["high"])
}

// addQueries adds the query in the search box (kql) and those of the filters
// below it. It answers the request and returns false if one is wrong.
func addQueries(w http.ResponseWriter, q url.Values, f *Filter) bool {
	for _, key := range []string{"kql", "filter"} {
		if len(q[key]) > 100 {
			http.Error(w, "too many filters", http.StatusBadRequest)
			return false
		}
		for _, text := range q[key] {
			e, err := parseQuery(text, time.Now())
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]any{"query_error": err, "in": key, "text": text})
				return false
			}
			if e != nil {
				f.exprs = append(f.exprs, e)
			}
		}
	}
	return true
}

// filterFromQuery builds a timeline Filter from URL query parameters, shared by
// the events and export endpoints.
func filterFromQuery(q url.Values, defLimit int) Filter {
	f := Filter{
		Kinds:       splitCSV(q.Get("kind")),
		Types:       splitCSV(q.Get("type")),
		MinSeverity: strings.ToLower(q.Get("min_severity")),
		Text:        q.Get("q"),
		Container:   q.Get("container"),
		Comm:        strings.TrimSpace(q.Get("comm")),
	}
	if v := q.Get("pid"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			f.PID, f.HasPID = uint32(n), true
		}
	}
	if v := q.Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.Since = t
		}
	}
	if v := q.Get("until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.Until = t
		}
	}
	f.Archives = q.Get("deep") == "1" || q.Get("deep") == "true"
	f.NoExcluded = q.Get("excluded") == "0"
	f.Limit = atoiDefault(q.Get("limit"), defLimit)
	f.Offset = atoiDefault(q.Get("offset"), 0)
	return f
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := filterFromQuery(q, 200)
	if !addQueries(w, q, &f) {
		return
	}
	f.Asc = q.Get("order") == "asc"
	if _, ok := sortColumns[q.Get("sort")]; ok {
		f.Sort = q.Get("sort")
	}
	st, device, ok := s.forDevice(w, r)
	if !ok {
		return
	}
	f.Device = device
	writeJSON(w, st.Query(f))
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if st, _, ok := s.forDevice(w, r); ok {
		writeJSON(w, st.Stats())
	}
}

// handleExport streams the records matching the current filter as CSV
// (default) or NDJSON (format=ndjson), as a file download. Up to 100000 rows.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := filterFromQuery(q, 100000)
	if !addQueries(w, q, &f) {
		return
	}
	if f.Limit <= 0 || f.Limit > 100000 {
		f.Limit = 100000
	}
	st, device, ok := s.forDevice(w, r)
	if !ok {
		return
	}
	f.Device = device
	stamp := time.Now().Format("20060102-150405")
	if q.Get("format") == "ndjson" {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=perch-timeline-%s.ndjson", stamp))
		enc := json.NewEncoder(w)
		st.Each(f, func(rec *Record) bool { return enc.Encode(rec) == nil })
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=perch-timeline-%s.csv", stamp))
	cw := csv.NewWriter(w)
	defer cw.Flush()
	cw.Write([]string{"seq", "time", "kind", "type", "severity", "pid", "ppid", "uid", "comm", "mitre", "excluded", "summary", "container", "container_image", "deleted", "device"})
	st.Each(f, func(rec *Record) bool {
		excl := ""
		if rec.Excluded {
			excl = "true"
		}
		deleted := ""
		if rec.Deleted {
			deleted = "true"
		}
		ct, image := "", ""
		if c := rec.Container; c != nil {
			ct, image = cmp.Or(c.Name, c.ID), c.Image
		}
		return cw.Write([]string{
			strconv.FormatUint(rec.Seq, 10),
			rec.Time.UTC().Format(time.RFC3339),
			rec.Kind, csvSafe(rec.Type), rec.Severity,
			u32(rec.PID), u32(rec.PPID), strconv.FormatUint(uint64(rec.UID), 10),
			csvSafe(rec.Comm), csvSafe(strings.Join(rec.MITRE, " ")), excl, csvSafe(rec.Summary),
			csvSafe(ct), csvSafe(image), deleted, rec.Device,
		}) == nil
	})
}

// handleMetrics exposes a minimal Prometheus text exposition of the timeline
// counters (loopback-only, like the rest of this server).
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	st := s.store.Stats()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP perch_records_total Records currently held in the timeline.\n")
	fmt.Fprintf(w, "# TYPE perch_records_total gauge\nperch_records_total %d\n", st.Total)
	if st.Capacity > 0 {
		fmt.Fprintf(w, "# HELP perch_ring_capacity Capacity of the timeline without a database.\n")
		fmt.Fprintf(w, "# TYPE perch_ring_capacity gauge\nperch_ring_capacity %d\n", st.Capacity)
	}
	fmt.Fprintf(w, "# HELP perch_records_by_kind Records held, by kind.\n# TYPE perch_records_by_kind gauge\n")
	for _, k := range sortedKeys(st.Kinds) {
		fmt.Fprintf(w, "perch_records_by_kind{kind=%q} %d\n", k, st.Kinds[k])
	}
	fmt.Fprintf(w, "# HELP perch_alerts_by_severity Alerts held, by severity.\n# TYPE perch_alerts_by_severity gauge\n")
	for _, sev := range []string{"info", "low", "medium", "high", "critical"} {
		fmt.Fprintf(w, "perch_alerts_by_severity{severity=%q} %d\n", sev, st.Severities[sev])
	}
	fmt.Fprintf(w, "# HELP perch_uptime_seconds Seconds since the server started.\n")
	fmt.Fprintf(w, "# TYPE perch_uptime_seconds counter\nperch_uptime_seconds %d\n", int(time.Since(s.startedAt).Seconds()))
	if ds := s.store.DiskStats(); ds.Records > 0 || ds.Segments > 0 {
		fmt.Fprintf(w, "# HELP perch_db_records_total Records persisted on disk across all segments.\n")
		fmt.Fprintf(w, "# TYPE perch_db_records_total gauge\nperch_db_records_total %d\n", ds.Records)
		fmt.Fprintf(w, "# HELP perch_db_segments Sealed timeline segments on disk.\n")
		fmt.Fprintf(w, "# TYPE perch_db_segments gauge\nperch_db_segments %d\n", ds.Segments)
		fmt.Fprintf(w, "# HELP perch_db_sealed_bytes Compressed bytes across sealed segments.\n")
		fmt.Fprintf(w, "# TYPE perch_db_sealed_bytes gauge\nperch_db_sealed_bytes %d\n", ds.SealedBytes)
	}
}

// handleHealth reports liveness plus a compact snapshot for monitoring probes.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.opt.Auth != nil { // reachable without a session, so say no more
		writeJSON(w, map[string]string{"status": "ok"})
		return
	}
	st := s.store.Stats()
	ds := s.store.DiskStats()
	writeJSON(w, map[string]any{
		"status":         "ok",
		"version":        version.Get().Version,
		"uptime_seconds": int(time.Since(s.startedAt).Seconds()),
		"records":        st.Total,
		"capacity":       st.Capacity,
		"db": map[string]any{
			"records":      ds.Records,
			"segments":     ds.Segments,
			"sealed_bytes": ds.SealedBytes,
			"active_bytes": ds.ActiveBytes,
		},
	})
}

// csvSafe neutralizes spreadsheet formula injection: a field that an analyst's
// spreadsheet would treat as a formula (because it begins with =, +, -, @, or a
// control char) is prefixed with an apostrophe so it is shown literally. The
// comm/summary/type fields can carry text chosen by a monitored hostile process.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func u32(v uint32) string {
	if v == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(v), 10)
}

func sortedKeys(m map[string]uint64) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// procRow is a process plus the count of alerts perch has recorded for it.
type procRow struct {
	sysmon.Process
	Alerts int `json:"alerts,omitempty"`
}

func (s *Server) handleProcesses(w http.ResponseWriter, r *http.Request) {
	procs := sysmon.Processes()
	started := make(map[uint32]time.Time, len(procs))
	for _, p := range procs {
		started[uint32(p.PID)] = p.Start
	}
	alerts := s.store.AlertCountsByPID(started)
	rows := make([]procRow, len(procs))
	for i, p := range procs {
		rows[i] = procRow{Process: p, Alerts: alerts[uint32(p.PID)]}
	}
	writeJSON(w, map[string]any{"total": len(rows), "processes": rows})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	conns := sysmon.Connections()
	writeJSON(w, map[string]any{"total": len(conns), "connections": conns})
}

// handleHosts returns the registry of remote hosts contacted (foreign-host
// tracking); empty when no registry is wired.
func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	hosts := s.opt.Net.Snapshot()
	if hosts == nil {
		hosts = []netmon.HostView{}
	}
	writeJSON(w, map[string]any{"total": len(hosts), "hosts": hosts})
}

// handleDeps returns the host dependency inventory (installed system packages
// and container images), re-collected at most once per depsTTL so repeated GETs
// stay cheap. It is read-only.
func (s *Server) handleDeps(w http.ResponseWriter, r *http.Request) {
	s.depsMu.Lock()
	defer s.depsMu.Unlock()
	if s.depsAt.IsZero() || time.Since(s.depsAt) > depsTTL {
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		s.depsCache = deps.Collect(ctx, deps.Options{})
		cancel()
		s.depsAt = time.Now()
		// Keep the last vulnerability scan attached so re-saving the freshly
		// collected inventory does not drop it from disk (it would otherwise be
		// lost on the next restart).
		s.vulnMu.Lock()
		s.depsCache.Vulns = s.vulnRep
		s.vulnMu.Unlock()
		if err := deps.Save(s.opt.DepsPath, s.depsCache); err != nil {
			slog.Warn("timeline: saving dependency cache", "err", err)
		}
	}
	inv := s.depsCache

	var vuln map[string]any
	s.vulnMu.Lock()
	if s.vulnRep != nil {
		vuln = map[string]any{
			"available":  s.vulnRep.Available,
			"scanned_at": s.vulnRep.ScannedAt,
			"summary":    s.vulnRep.Summary,
			"targets":    len(s.vulnRep.Targets),
			"scanner":    s.vulnRep.Scanner,
			"err":        s.vulnRep.Err,
		}
	}
	s.vulnMu.Unlock()

	writeJSON(w, map[string]any{
		"collected": inv.Collected,
		"sources":   inv.Sources,
		"packages":  inv.Packages,
		"images":    inv.Images,
		"counts":    map[string]int{"packages": len(inv.Packages), "images": len(inv.Images)},
		"vulns":     vuln,
	})
}

// handleVulns returns the latest vulnerability scan (GET) or triggers a fresh
// scan (POST — CSRF-guarded by the middleware). When scanning is disabled or no
// scan has run yet, GET returns an empty, available=false report.
func (s *Server) handleVulns(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.vulnMu.Lock()
		rep := s.vulnRep
		s.vulnMu.Unlock()
		if rep == nil {
			writeJSON(w, deps.VulnReport{Scanner: "trivy", Summary: map[string]int{}, Err: "no scan yet (enable with -vuln-scan)"})
			return
		}
		writeJSON(w, rep)
	case http.MethodPost:
		if !s.opt.VulnScan {
			http.Error(w, "vulnerability scanning disabled (run with -vuln-scan)", http.StatusServiceUnavailable)
			return
		}
		// Run in the background so the request returns promptly; the GUI polls.
		go s.refreshVulns(context.Background())
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, map[string]any{"status": "scanning"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleVulnHistory returns the time series of past scan totals (by severity),
// optionally limited to points at or after ?since=<unix-nanoseconds>. It feeds
// the Trends "vulnerabilities over time" graph.
func (s *Server) handleVulnHistory(w http.ResponseWriter, r *http.Request) {
	var since time.Time
	if q := r.URL.Query().Get("since"); q != "" {
		if ns, err := strconv.ParseInt(q, 10, 64); err == nil && ns > 0 {
			since = time.Unix(0, ns)
		}
	}
	s.vulnMu.Lock()
	out := make([]vulnHistPoint, 0, len(s.vulnHist))
	for _, p := range s.vulnHist {
		if since.IsZero() || !p.At.Before(since) {
			out = append(out, p)
		}
	}
	s.vulnMu.Unlock()
	writeJSON(w, map[string]any{"points": out})
}

// refreshBrowser re-reads the browser history databases and persists the
// snapshot. The caller holds no lock. Safe to call concurrently with handlers.
func (s *Server) refreshBrowser() browser.Report {
	rep := browser.Collect(browser.Options{})
	s.browserMu.Lock()
	s.browserRep, s.browserAt = rep, time.Now()
	s.browserMu.Unlock()
	if err := browser.Save(s.opt.BrowserPath, rep); err != nil {
		slog.Warn("timeline: saving browsing-history snapshot", "err", err)
	}
	return rep
}

// handleBrowser returns the browsing-history snapshot (GET), re-reading the
// browsers' databases at most once per browserTTL, or forces a refresh (POST,
// CSRF-guarded by the middleware). When tracking is disabled it reports
// enabled=false so the GUI can explain how to turn it on. Read-only on disk
// except for the 0600 cache it maintains; it never modifies the browser DBs.
func (s *Server) handleBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.opt.BrowserTrack {
		writeJSON(w, map[string]any{
			"enabled": false,
			"note":    "browser URL tracking is disabled (run with -browser)",
			"visits":  []browser.Visit{}, "sources": []browser.Source{},
		})
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.browserMu.Lock()
		stale := s.browserAt.IsZero() || time.Since(s.browserAt) > browserTTL
		s.browserMu.Unlock()
		if stale {
			s.refreshBrowser()
		}
		s.browserMu.Lock()
		rep := s.browserRep
		s.browserMu.Unlock()
		writeJSON(w, map[string]any{
			"enabled":   true,
			"collected": rep.Collected,
			"truncated": rep.Truncated,
			"visits":    rep.Visits,
			"sources":   rep.Sources,
			"domains":   browser.ByDomain(rep.Visits),
			"counts":    map[string]int{"visits": len(rep.Visits), "sources": len(rep.Sources)},
		})
	case http.MethodPost:
		go s.refreshBrowser()
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, map[string]any{"status": "reading"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleSeries returns time-bucketed activity for the trends charts.
func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	window := time.Hour
	if v := q.Get("window"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			window = d
		}
	}
	buckets := atoiDefault(q.Get("buckets"), 60)
	writeJSON(w, s.store.Series(window, buckets))
}

// handleExclusions lists (GET) or adds/updates (POST) exclusions, reading and writing
// the same YAML file the CLI and the running monitor use. After a write the
// monitor reloads it immediately via the OnExclusionsChanged hook (falling back
// to its periodic mtime poll for edits made by other processes).
func (s *Server) handleExclusions(w http.ResponseWriter, r *http.Request) {
	if s.opt.ExclusionsPath == "" {
		http.Error(w, "exclusion management disabled (run with -exclusions/-timeline)", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		set, err := exclude.Load(s.opt.ExclusionsPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		items := set.List()
		writeJSON(w, map[string]any{"total": len(items), "exclusions": items, "path": s.opt.ExclusionsPath})
	case http.MethodPost:
		// replace_index, when set, updates the exclusion at that list position
		// in place instead of appending — the GUI's "update" path.
		var in struct {
			exclude.Exclusion
			ReplaceIndex *int `json:"replace_index"`
		}
		if err := decodeJSON(w, r, &in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		in.Added = time.Now()
		if err := in.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		set, err := exclude.Load(s.opt.ExclusionsPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		items := set.List()
		if in.ReplaceIndex != nil {
			i := *in.ReplaceIndex
			if i < 0 || i >= len(items) {
				http.Error(w, "replace_index out of range", http.StatusBadRequest)
				return
			}
			if in.Suggestions == nil {
				in.Suggestions = items[i].Suggestions
			}
			in.KeepSuggestions()
			items[i] = in.Exclusion
		} else {
			in.KeepSuggestions()
			items = append(items, in.Exclusion)
		}
		if err := exclude.Save(s.opt.ExclusionsPath, items); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.exclusionsChanged()
		writeJSON(w, map[string]any{"total": len(items), "exclusions": items})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleCommon proposes one exclusion for several alerts (POST). It changes
// nothing.
func (s *Server) handleCommon(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Alerts []suggest.Alert `json:"alerts"`
	}
	if err := decodeLargeJSON(w, r, &in, 8<<20); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if n := len(in.Alerts); n == 0 || n > 5000 {
		http.Error(w, "between 1 and 5000 alerts are needed", http.StatusBadRequest)
		return
	}
	writeJSON(w, suggest.Common(in.Alerts))
}

// handleExclusionDelete removes exclusions by id or list index (POST).
func (s *Server) handleExclusionDelete(w http.ResponseWriter, r *http.Request) {
	if s.opt.ExclusionsPath == "" {
		http.Error(w, "exclusion management disabled", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID    string `json:"id"`
		Index *int   `json:"index"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	set, err := exclude.Load(s.opt.ExclusionsPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	items := set.List()
	kept := make([]exclude.Exclusion, 0, len(items))
	removed := 0
	for i, e := range items {
		match := (req.Index != nil && i == *req.Index) ||
			(req.ID != "" && e.ID == req.ID)
		if match {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	if removed == 0 {
		http.Error(w, "no matching exclusion", http.StatusNotFound)
		return
	}
	if err := exclude.Save(s.opt.ExclusionsPath, kept); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.exclusionsChanged()
	writeJSON(w, map[string]any{"total": len(kept), "exclusions": kept, "removed": removed})
}

// handleBundles proposes consolidating path exclusions that share a safe common
// directory into one prefix exclusion (GET). min defaults to 3.
func (s *Server) handleBundles(w http.ResponseWriter, r *http.Request) {
	if s.opt.ExclusionsPath == "" {
		writeJSON(w, map[string]any{"total": 0, "bundles": []any{}})
		return
	}
	min := 3
	if v := r.URL.Query().Get("min"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 2 {
			min = n
		}
	}
	set, err := exclude.Load(s.opt.ExclusionsPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	bundles := suggest.BundleExclusions(set.List(), min)
	if bundles == nil {
		bundles = []suggest.Bundle{}
	}
	writeJSON(w, map[string]any{"total": len(bundles), "bundles": bundles, "min": min})
}

// handleBundleApply replaces the exclusions of one bundle (identified by its
// prefix) with the single merged prefix exclusion (POST {"prefix": "..."}). The
// server recomputes bundles from the live file so a stale client index can
// never delete the wrong entry.
func (s *Server) handleBundleApply(w http.ResponseWriter, r *http.Request) {
	if s.opt.ExclusionsPath == "" {
		http.Error(w, "exclusion management disabled", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Prefix string `json:"prefix"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	set, err := exclude.Load(s.opt.ExclusionsPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	items := set.List()
	var match *suggest.Bundle
	for _, b := range suggest.BundleExclusions(items, 2) {
		if b.Prefix == req.Prefix {
			bb := b
			match = &bb
			break
		}
	}
	if match == nil {
		http.Error(w, "no such bundle (it may have changed)", http.StatusNotFound)
		return
	}
	drop := map[int]bool{}
	for _, i := range match.Indexes {
		drop[i] = true
	}
	kept := make([]exclude.Exclusion, 0, len(items))
	for i, e := range items {
		if !drop[i] {
			kept = append(kept, e)
		}
	}
	merged := match.Exclusion()
	merged.Added = time.Now()
	kept = append(kept, merged)
	if err := exclude.Save(s.opt.ExclusionsPath, kept); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.exclusionsChanged()
	writeJSON(w, map[string]any{"total": len(kept), "exclusions": kept, "replaced": len(drop), "prefix": match.Prefix})
}

// dismissedPath is where cleared suggestions are stored. It defaults to a file
// next to the exclusions file so the CLI and GUI agree without extra config.
func (s *Server) dismissedPath() string {
	if s.opt.DismissedPath != "" {
		return s.opt.DismissedPath
	}
	if s.opt.ExclusionsPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.opt.ExclusionsPath), "suggest-dismissed.json")
}

// handleSuggestions mines the timeline for recurring benign alerts and returns
// proposed exclusions not already covered by the current set and not cleared by
// the operator (GET).
func (s *Server) handleSuggestions(w http.ResponseWriter, r *http.Request) {
	if s.opt.ExclusionsPath == "" || s.opt.TimelinePath == "" || s.opt.TimelinePath == "-" {
		writeJSON(w, map[string]any{"total": 0, "suggestions": []any{}})
		return
	}
	min := s.opt.SuggestMin
	if v := r.URL.Query().Get("min"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			min = n
		}
	}
	cur, _ := exclude.Load(s.opt.ExclusionsPath)
	dis, _ := suggest.LoadDismissed(s.dismissedPath())
	cands, err := suggest.FromTimeline(s.opt.TimelinePath, min, cur, dis)
	if err != nil {
		writeJSON(w, map[string]any{"total": 0, "suggestions": []any{}})
		return
	}
	writeJSON(w, map[string]any{"total": len(cands), "suggestions": cands, "min": min, "cleared": dis.Len()})
}

// handleSuggestionDismiss clears suggestions so they stop appearing (POST).
// Body variants:
//
//	{"rule":...,"exe":...,"comm":...}  clear one suggestion
//	{"all":true}                       clear every suggestion currently listed
//	{"reset":true}                     forget all previously cleared suggestions
func (s *Server) handleSuggestionDismiss(w http.ResponseWriter, r *http.Request) {
	if s.dismissedPath() == "" {
		http.Error(w, "suggestion management disabled", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		exclude.Suggestion
		All   bool `json:"all"`
		Reset bool `json:"reset"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	path := s.dismissedPath()

	if req.Reset {
		if err := suggest.SaveDismissed(path, nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"reset": true})
		return
	}

	dis, err := suggest.LoadDismissed(path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	added := 0
	switch {
	case req.All:
		// Clear everything currently listed (honours the default min).
		cur, _ := exclude.Load(s.opt.ExclusionsPath)
		cands, err := suggest.FromTimeline(s.opt.TimelinePath, s.opt.SuggestMin, cur, dis)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, c := range cands {
			if dis.Add(c) {
				added++
			}
		}
	case req.Rule != "":
		if dis.Add(suggest.Candidate{Rule: req.Rule, Exe: req.Exe, Comm: req.Comm, Container: req.Container, Parent: req.Parent}) {
			added++
		}
	default:
		http.Error(w, "specify rule, all, or reset", http.StatusBadRequest)
		return
	}
	if err := suggest.SaveDismissed(path, dis); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"cleared": added, "total_cleared": dis.Len()})
}

// decodeJSON reads a small JSON body into v, rejecting oversize or junk input.
// handleIncidents lists the incidents, or closes or reopens one (POST).
func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var req struct {
			ID     int    `json:"id"`
			Status string `json:"status"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if s.opt.Incidents == nil {
			http.Error(w, "alerts are not combined into incidents", http.StatusServiceUnavailable)
			return
		}
		if err := s.opt.Incidents.SetStatus(req.ID, req.Status); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	writeJSON(w, map[string]any{"incidents": s.opt.Incidents.List(), "others": s.otherIncidents()})
}

// handleApps lists the applications, or takes an answer about one (POST).
func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if s.opt.Apps == nil {
			http.Error(w, "applications are not looked for (see -applications)", http.StatusServiceUnavailable)
			return
		}
		var ans apps.Answer
		if err := decodeJSON(w, r, &ans); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.opt.Apps.Answer(ans); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	list := s.opt.Apps.List()
	if list == nil {
		list = []apps.App{}
	}
	writeJSON(w, map[string]any{"enabled": s.opt.Apps != nil, "apps": list})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	return decodeLargeJSON(w, r, v, 64*1024)
}

func decodeLargeJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}
