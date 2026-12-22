package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config lists the intelligence sources.
type Config struct {
	// Files are local feed files or directories (any format Parse accepts).
	Files []string
	// URLs are remote feeds, downloaded into CacheDir and refreshed.
	URLs []string
	// OTXKey enables AlienVault OTX (subscribed pulses).
	OTXKey string
	// OTXBase defaults to https://otx.alienvault.com.
	OTXBase string
	// OTXDays bounds the first OTX sync to pulses modified in the last
	// OTXDays days (default 90).
	OTXDays int
	// CacheDir keeps downloaded feeds so restarts work offline.
	CacheDir string
	// HTTP is the client for downloads (default: 60s timeout).
	HTTP *http.Client
}

// Manager owns the current Store and refreshes it from the sources.
type Manager struct {
	cfg   Config
	store atomic.Pointer[Store]
	mu    sync.Mutex // serialises updates
	// OnUpdate, if set, is called with each new store.
	OnUpdate func(*Store)
	// OnResult, if set, is called with the outcome of each Update.
	OnResult func(error)
}

// NewManager returns a manager with an empty store.
func NewManager(cfg Config) *Manager {
	if cfg.OTXBase == "" {
		cfg.OTXBase = "https://otx.alienvault.com"
	}
	if cfg.OTXDays == 0 {
		cfg.OTXDays = 90
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 60 * time.Second, CheckRedirect: safeRedirect}
	}
	m := &Manager{cfg: cfg}
	m.store.Store(NewStore())
	return m
}

// Enabled reports whether any source is configured.
func (m *Manager) Enabled() bool {
	return len(m.cfg.Files) > 0 || len(m.cfg.URLs) > 0 || m.cfg.OTXKey != ""
}

// Store returns the current indicator store.
func (m *Manager) Store() *Store { return m.store.Load() }

// Rebuild re-reads local files and cached downloads (no network).
func (m *Manager) Rebuild() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rebuild()
}

// Update downloads remote sources, then rebuilds the store. Download
// errors are returned but do not discard what is cached.
func (m *Manager) Update(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	for _, u := range m.cfg.URLs {
		if err := m.fetchURL(ctx, u); err != nil {
			errs = append(errs, fmt.Errorf("feed %s: %w", redact(u), err))
		}
	}
	if m.cfg.OTXKey != "" {
		if n, err := m.syncOTX(ctx); err != nil {
			errs = append(errs, fmt.Errorf("otx: %w", err))
		} else {
			slog.Info("OTX sync", "updated_pulses", n)
		}
	}
	if err := m.rebuild(); err != nil {
		errs = append(errs, err)
	}
	err := errors.Join(errs...)
	if m.OnResult != nil {
		m.OnResult(err)
	}
	return err
}

// Run refreshes the sources every interval until ctx is done.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.Update(ctx); err != nil {
				slog.Warn("threat intel update", "err", err)
			}
		}
	}
}

func (m *Manager) rebuild() error {
	s := NewStore()
	var errs []error
	add := func(inds []Indicator, yara []YaraRule) {
		for _, i := range inds {
			s.Add(i)
		}
		s.Yara = append(s.Yara, yara...)
	}
	files, err := feedFiles(m.cfg.Files)
	if err != nil {
		errs = append(errs, err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		inds, yara, err := Parse(data, "file:"+filepath.Base(f))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		add(inds, yara)
	}
	for _, u := range m.cfg.URLs {
		data, err := os.ReadFile(m.urlCache(u))
		if err != nil {
			continue // never downloaded yet
		}
		inds, yara, err := Parse(data, "feed:"+feedName(u))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		add(inds, yara)
	}
	if m.cfg.OTXKey != "" {
		pulses, _, _ := m.loadOTXCache()
		for _, p := range pulses {
			add(otxIndicators(p, "otx"))
		}
	}
	m.store.Store(s)
	if m.OnUpdate != nil {
		m.OnUpdate(s)
	}
	return errors.Join(errs...)
}

func feedFiles(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return out, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && !strings.HasPrefix(d.Name(), ".") {
				out = append(out, path)
			}
			return err
		})
		if err != nil {
			return out, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// ---------------------------------------------------------------- URL feeds

func (m *Manager) urlCache(u string) string {
	sum := sha256.Sum256([]byte(u))
	return filepath.Join(m.cfg.CacheDir, "feeds", hex.EncodeToString(sum[:8])+".feed")
}

func (m *Manager) fetchURL(ctx context.Context, u string) error {
	if m.cfg.CacheDir == "" {
		return errors.New("no cache directory for downloads")
	}
	path := m.urlCache(u)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "perch")
	if st, err := os.Stat(path); err == nil {
		req.Header.Set("If-Modified-Since", st.ModTime().UTC().Format(http.TimeFormat))
	}
	resp, err := m.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return nil
	case resp.StatusCode != http.StatusOK:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return writeAtomic(path, io.LimitReader(resp.Body, maxFeedBytes))
}

// Caps on untrusted feed responses. Feeds are downloaded and parsed from the
// network, so bound them to limit memory/disk exhaustion from a hostile or
// compromised source. IoC feeds are far smaller than these in practice.
const (
	maxFeedBytes    = 64 << 20 // per URL feed, written to the disk cache
	maxOTXPageBytes = 32 << 20 // per OTX page, decoded in memory
)

// safeRedirect bounds redirect chains and refuses redirects whose target is a
// loopback, private, link-local or unspecified IP literal, a basic guard
// against a feed server steering perch at an internal/metadata endpoint
// (SSRF). It also rejects non-http(s) schemes.
func safeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("stopped after %d redirects", len(via))
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect to scheme %q", req.URL.Scheme)
	}
	if ip := net.ParseIP(req.URL.Hostname()); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("refusing redirect to non-public address %s", ip)
		}
	}
	return nil
}

func feedName(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "url"
	}
	return p.Host + p.Path
}

// redact hides query strings, which often carry API keys.
func redact(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i] + "?…"
	}
	return u
}

func writeAtomic(path string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, r); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ---------------------------------------------------------------------- OTX

type otxCache struct {
	Since  string              `json:"since"`
	Pulses map[string]otxPulse `json:"pulses"`
}

func (m *Manager) otxCachePath() string { return filepath.Join(m.cfg.CacheDir, "otx", "pulses.json") }

func (m *Manager) loadOTXCache() (map[string]otxPulse, string, error) {
	data, err := os.ReadFile(m.otxCachePath())
	if err != nil {
		return map[string]otxPulse{}, "", err
	}
	var c otxCache
	if err := json.Unmarshal(data, &c); err != nil {
		return map[string]otxPulse{}, "", err
	}
	if c.Pulses == nil {
		c.Pulses = map[string]otxPulse{}
	}
	return c.Pulses, c.Since, nil
}

// syncOTX fetches subscribed pulses modified since the last sync and merges
// them into the cache. It returns the number of pulses received.
func (m *Manager) syncOTX(ctx context.Context) (int, error) {
	if m.cfg.CacheDir == "" {
		return 0, errors.New("no cache directory")
	}
	pulses, since, _ := m.loadOTXCache()
	start := time.Now().UTC()
	if since == "" {
		since = start.AddDate(0, 0, -m.cfg.OTXDays).Format("2006-01-02T15:04:05")
	}
	next := fmt.Sprintf("%s/api/v1/pulses/subscribed?limit=50&modified_since=%s",
		strings.TrimSuffix(m.cfg.OTXBase, "/"), url.QueryEscape(since))
	n := 0
	for page := 0; next != "" && page < 1000; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return n, err
		}
		req.Header.Set("X-OTX-API-KEY", m.cfg.OTXKey)
		req.Header.Set("User-Agent", "perch")
		resp, err := m.cfg.HTTP.Do(req)
		if err != nil {
			return n, err
		}
		var body struct {
			Results []otxPulse `json:"results"`
			Next    *string    `json:"next"`
		}
		if resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			if resp.StatusCode == http.StatusForbidden && strings.Contains(string(msg), "Approval required") {
				return n, fmt.Errorf("blocked by the sandbox network policy: %s", strings.TrimSpace(string(msg)))
			}
			return n, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, maxOTXPageBytes)).Decode(&body)
		resp.Body.Close()
		if err != nil {
			return n, fmt.Errorf("decode: %w", err)
		}
		for _, p := range body.Results {
			pulses[p.ID] = p
			n++
		}
		next = ""
		if body.Next != nil {
			next = *body.Next
		}
	}
	data, err := json.Marshal(otxCache{Since: start.Format("2006-01-02T15:04:05"), Pulses: pulses})
	if err != nil {
		return n, err
	}
	return n, writeAtomic(m.otxCachePath(), strings.NewReader(string(data)))
}
