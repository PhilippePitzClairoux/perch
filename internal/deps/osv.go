package deps

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// This file implements the embedded, offline vulnerability database: it
// downloads OSV's per-ecosystem exports once, folds them into a compact local
// index, and matches installed packages against it with no external scanner.

// osvBucket is the public OSV export bucket. Each ecosystem has an all.zip of
// one JSON document per advisory.
const osvBucket = "https://osv-vulnerabilities.storage.googleapis.com"

// DefaultOSVEcosystems are the distro bases perch syncs by default. Each covers
// every release within it (e.g. "Debian" includes Debian:10…13).
var DefaultOSVEcosystems = []string{"Debian", "Ubuntu", "Alpine"}

// OSVEntry is one advisory's effect on one package (within one ecosystem).
type OSVEntry struct {
	ID         string `json:"id"`
	Severity   string `json:"severity"`
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
	Title      string `json:"title,omitempty"`
}

// OSVIndex is the loaded, queryable database.
type OSVIndex struct {
	SyncedAt   time.Time             `json:"synced_at"`
	Ecosystems []string              `json:"ecosystems"`
	Count      int                   `json:"count"`
	Entries    map[string][]OSVEntry `json:"entries"`           // key: ecosystem + 0x00 + lower(pkg)
	Sources    map[string]OSVSource  `json:"sources,omitempty"` // provenance per ecosystem
}

// OSVSource records what was ingested for one ecosystem: the SHA-256 and size of
// the downloaded all.zip and how many advisory entries it yielded. OSV's exports
// are not signed upstream, so this is the provenance perch can offer — enough to
// audit exactly what was folded in and to detect a truncated or neutered
// download (see the regression guard in SyncOSV).
type OSVSource struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Count  int    `json:"count"`
}

// OSVRegressionError reports that one or more ecosystems' advisory counts
// collapsed relative to the previous index — the signature of a poisoned or
// truncated download that would silently neuter vulnerability detection. The
// previous index is kept; pass ForceSync to override.
type OSVRegressionError struct{ Drops []string }

func (e *OSVRegressionError) Error() string {
	return "OSV sync refused: advisory count collapsed (possible poisoned/truncated download): " +
		strings.Join(e.Drops, "; ") + " — re-run with force to override"
}

// SyncOption configures SyncOSV.
type SyncOption func(*syncOptions)

type syncOptions struct{ force bool }

// ForceSync overwrites the local index even if the regression guard trips.
func ForceSync() SyncOption { return func(o *syncOptions) { o.force = true } }

// regressionFactor: refuse a sync if an ecosystem that previously had at least
// regressionFloor advisories drops below this fraction of its prior count.
const (
	regressionFactor = 0.5
	regressionFloor  = 50
)

func osvKey(ecosystem, pkg string) string {
	return ecosystem + "\x00" + strings.ToLower(pkg)
}

// indexFileName is where the folded index is cached.
const indexFileName = "osv-index.json.gz"

// osvDoc is the subset of the OSV schema we parse from each advisory file.
type osvDoc struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

// HTTPGetter fetches a URL; injectable so tests avoid the network.
type HTTPGetter func(ctx context.Context, url string) (io.ReadCloser, error)

func httpGet(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "perch-vulndb")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

// SyncOSV downloads the given ecosystem exports and writes a folded index to
// cacheDir. get may be nil (uses the real HTTP client). It returns the index it
// wrote. Each all.zip is read fully into memory (tens of MB) and discarded.
func SyncOSV(ctx context.Context, cacheDir string, ecosystems []string, get HTTPGetter, opts ...SyncOption) (*OSVIndex, error) {
	if cacheDir == "" {
		return nil, fmt.Errorf("no cache directory configured")
	}
	if len(ecosystems) == 0 {
		ecosystems = DefaultOSVEcosystems
	}
	if get == nil {
		get = httpGet
	}
	var o syncOptions
	for _, fn := range opts {
		fn(&o)
	}
	idx := &OSVIndex{SyncedAt: time.Now(), Ecosystems: ecosystems,
		Entries: map[string][]OSVEntry{}, Sources: map[string]OSVSource{}}
	for _, base := range ecosystems {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		url := fmt.Sprintf("%s/%s/all.zip", osvBucket, base)
		rc, err := get(ctx, url)
		if err != nil {
			return nil, fmt.Errorf("syncing %s: %w", base, err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", base, err)
		}
		sum := sha256.Sum256(data)
		added, err := foldZip(data, idx)
		if err != nil {
			return nil, fmt.Errorf("indexing %s: %w", base, err)
		}
		idx.Sources[base] = OSVSource{SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(data)), Count: added}
	}
	for k := range idx.Entries {
		idx.Count += len(idx.Entries[k])
	}
	// Regression guard: a poisoned or truncated download shows up as an
	// ecosystem whose advisory count collapses versus the last good index.
	// Refuse to overwrite in that case unless forced, so an attacker cannot
	// silently neuter detection by serving an empty all.zip.
	if !o.force {
		if prev, err := LoadOSV(cacheDir); err == nil {
			if re := regressionAgainst(prev, idx); re != nil {
				return nil, re
			}
		}
	}
	if err := writeIndex(cacheDir, idx); err != nil {
		return nil, err
	}
	return idx, nil
}

// regressionAgainst reports ecosystems whose advisory count collapsed from prev
// to next, or nil if none did.
func regressionAgainst(prev, next *OSVIndex) *OSVRegressionError {
	var drops []string
	for eco, ps := range prev.Sources {
		if ps.Count < regressionFloor {
			continue // too small to judge
		}
		ns, ok := next.Sources[eco]
		if !ok {
			continue // ecosystem no longer requested
		}
		if float64(ns.Count) < float64(ps.Count)*regressionFactor {
			drops = append(drops, fmt.Sprintf("%s %d→%d", eco, ps.Count, ns.Count))
		}
	}
	if len(drops) == 0 {
		return nil
	}
	sort.Strings(drops)
	return &OSVRegressionError{Drops: drops}
}

// foldZip reads every advisory JSON in an OSV all.zip into the index and returns
// the number of (package-affecting) entries it added.
func foldZip(data []byte, idx *OSVIndex) (int, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return 0, err
	}
	before := countEntries(idx)
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return 0, err
		}
		var doc osvDoc
		dec := json.NewDecoder(rc)
		derr := dec.Decode(&doc)
		rc.Close()
		if derr != nil {
			continue // skip a malformed record rather than fail the whole sync
		}
		foldDoc(&doc, idx)
	}
	return countEntries(idx) - before, nil
}

// countEntries totals the advisory entries across all packages in the index.
func countEntries(idx *OSVIndex) int {
	n := 0
	for k := range idx.Entries {
		n += len(idx.Entries[k])
	}
	return n
}

func foldDoc(doc *osvDoc, idx *OSVIndex) {
	id := preferCVE(doc.ID, doc.Aliases, doc.Upstream)
	sev := docSeverity(doc)
	title := doc.Summary
	if title == "" {
		title = firstSentence(doc.Details)
	}
	for _, aff := range doc.Affected {
		eco := aff.Package.Ecosystem
		name := aff.Package.Name
		if eco == "" || name == "" {
			continue
		}
		var intro, fixed string
		for _, r := range aff.Ranges {
			if r.Type != "ECOSYSTEM" && r.Type != "" {
				continue
			}
			for _, ev := range r.Events {
				if ev.Introduced != "" {
					intro = ev.Introduced
				}
				if ev.Fixed != "" {
					fixed = ev.Fixed
				}
			}
		}
		if intro == "" && fixed == "" {
			// No usable range (e.g. git-only ranges); skip — we cannot decide.
			continue
		}
		esev := sev
		if aff.DatabaseSpecific.Severity != "" {
			esev = normalizeSeverity(aff.DatabaseSpecific.Severity)
		}
		key := osvKey(eco, name)
		idx.Entries[key] = append(idx.Entries[key], OSVEntry{
			ID: id, Severity: esev, Introduced: intro, Fixed: fixed, Title: title,
		})
	}
}

// docSeverity derives a qualitative severity: an explicit qualitative field
// first, else the highest CVSS v3 vector, else "unknown".
func docSeverity(doc *osvDoc) string {
	if doc.DatabaseSpecific.Severity != "" {
		return normalizeSeverity(doc.DatabaseSpecific.Severity)
	}
	best := ""
	bestScore := -1.0
	for _, s := range doc.Severity {
		if sc, sev, ok := cvssQualitative(s.Score); ok && sc > bestScore {
			bestScore, best = sc, sev
		}
	}
	if best == "" {
		return "unknown"
	}
	return best
}

// Match returns the advisories affecting (ecosystem, name, version).
func (idx *OSVIndex) Match(ecosystem, name, version string) []Vuln {
	if idx == nil || version == "" {
		return nil
	}
	entries := idx.Entries[osvKey(ecosystem, name)]
	var out []Vuln
	for _, e := range entries {
		if e.Introduced != "" && e.Introduced != "0" {
			if verCompare(ecosystem, version, e.Introduced) < 0 {
				continue
			}
		}
		if e.Fixed != "" {
			if verCompare(ecosystem, version, e.Fixed) >= 0 {
				continue // already at or past the fix
			}
		}
		out = append(out, Vuln{
			ID: e.ID, Severity: e.Severity, Pkg: name,
			Installed: version, Fixed: e.Fixed, Title: e.Title,
			URL: osvURL(e.ID),
		})
	}
	return out
}

// LoadOSV loads a folded index previously written by SyncOSV.
func LoadOSV(cacheDir string) (*OSVIndex, error) {
	f, err := os.Open(filepath.Join(cacheDir, indexFileName))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	var idx OSVIndex
	if err := json.NewDecoder(gz).Decode(&idx); err != nil {
		return nil, err
	}
	return &idx, nil
}

func writeIndex(cacheDir string, idx *OSVIndex) error {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(cacheDir, ".osv-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	gz := gzip.NewWriter(tmp)
	enc := json.NewEncoder(gz)
	if err := enc.Encode(idx); err != nil {
		gz.Close()
		tmp.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(cacheDir, indexFileName))
}

// ---- small helpers ----

func preferCVE(id string, aliasLists ...[]string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, list := range aliasLists {
		for _, a := range list {
			if strings.HasPrefix(a, "CVE-") {
				return a
			}
		}
	}
	return id
}

func osvURL(id string) string {
	if strings.HasPrefix(id, "CVE-") {
		return "https://osv.dev/vulnerability/" + id
	}
	return "https://osv.dev/vulnerability/" + id
}

func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '.'); i > 0 && i < 160 {
		return s[:i+1]
	}
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

// sortedEcosystems returns the ecosystem bases, for stable display/logs.
func sortedEcosystems(ecos []string) []string {
	cp := append([]string(nil), ecos...)
	sort.Strings(cp)
	return cp
}
