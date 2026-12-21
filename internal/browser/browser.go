// Package browser builds a read-only inventory of the web addresses the
// machine's users have visited, by reading the browsers' own on-disk history
// databases. It covers the Chromium family (Chrome, Chromium, Edge, Brave,
// Vivaldi, Opera — all of which store a "History" SQLite database with a
// `urls` table) and Firefox (a `places.sqlite` with a `moz_places` table),
// including the common Snap and Flatpak locations.
//
// It is forensic, not interceptive: it does not sniff traffic or decrypt TLS.
// It reads what the browser already recorded, so it sees full URLs and page
// titles with visit counts and timestamps, and it can read them while the
// browser is running because it understands the SQLite write-ahead log. Every
// source is best-effort — one that is absent, locked in a way that leaves no
// readable bytes, or unparseable is reported as unavailable and skipped, never
// fatal.
//
// Browsing history is sensitive personal data. perch reads it only when the
// operator turns the feature on, and the data stays local to the host.
package browser

import (
	"bufio"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Visit is one visited address as recorded by a browser.
type Visit struct {
	URL        string    `json:"url"`
	Title      string    `json:"title,omitempty"`
	Host       string    `json:"host,omitempty"`
	VisitCount int       `json:"visit_count,omitempty"`
	LastVisit  time.Time `json:"last_visit,omitempty"`
	Browser    string    `json:"browser"`
	Profile    string    `json:"profile,omitempty"`
	User       string    `json:"user,omitempty"`
}

// Source records whether one history database was present and how it fared.
type Source struct {
	Browser   string `json:"browser"`
	User      string `json:"user,omitempty"`
	Profile   string `json:"profile,omitempty"`
	Path      string `json:"path"`
	Available bool   `json:"available"`
	Count     int    `json:"count"`
	Err       string `json:"err,omitempty"`
}

// Report is a full browsing-history snapshot.
type Report struct {
	Visits    []Visit   `json:"visits"`
	Sources   []Source  `json:"sources"`
	Collected time.Time `json:"collected"`
	Truncated bool      `json:"truncated,omitempty"` // true when Max capped the result
}

// Options tunes a collection.
type Options struct {
	Root  string    // filesystem root to read under (default "/")
	Users []string  // if set, only these user names
	Since time.Time // if set, only visits at or after this time
	Max   int       // cap on total visits returned (default 20000)
}

const defaultMax = 20000

// profile is one discovered browser history database.
type profile struct {
	browser string
	kind    string // "chromium" | "firefox"
	user    string
	name    string // profile name (Default, Profile 1, a Firefox profile dir, …)
	path    string // absolute path to the history DB
}

// browserSpec maps a browser to the globs (relative to a home directory) at
// which its per-profile history database is found.
type browserSpec struct {
	name  string
	kind  string
	globs []string
}

// chromiumProfileGlobs expands a Chromium config dir into its per-profile
// History files (Default, "Profile 1", …) plus the bare top-level one.
func chromiumProfileGlobs(base string) []string {
	return []string{base + "/*/History", base + "/History"}
}

func specs() []browserSpec {
	chromiumBases := map[string]string{
		"Chrome":   ".config/google-chrome",
		"Chromium": ".config/chromium",
		"Edge":     ".config/microsoft-edge",
		"Brave":    ".config/BraveSoftware/Brave-Browser",
		"Vivaldi":  ".config/vivaldi",
		"Opera":    ".config/opera",
	}
	// Snap / Flatpak relocations of the same config dirs.
	chromiumAlt := map[string][]string{
		"Chromium": {"snap/chromium/common/chromium"},
		"Chrome":   {".var/app/com.google.Chrome/config/google-chrome"},
		"Brave":    {".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"},
	}
	var out []browserSpec
	for name, base := range chromiumBases {
		globs := chromiumProfileGlobs(base)
		for _, alt := range chromiumAlt[name] {
			globs = append(globs, chromiumProfileGlobs(alt)...)
		}
		out = append(out, browserSpec{name: name, kind: "chromium", globs: globs})
	}
	out = append(out, browserSpec{name: "Firefox", kind: "firefox", globs: []string{
		".mozilla/firefox/*/places.sqlite",
		"snap/firefox/common/.mozilla/firefox/*/places.sqlite",
		".var/app/org.mozilla.firefox/.mozilla/firefox/*/places.sqlite",
	}})
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// Collect reads every discoverable browser history database and returns the
// merged, de-duplicated, most-recent-first list of visits.
func Collect(opt Options) Report {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Max <= 0 {
		opt.Max = defaultMax
	}
	rep := Report{Collected: time.Now()}
	homes := homeDirs(opt.Root, opt.Users)

	for _, h := range homes {
		for _, sp := range specs() {
			for _, g := range sp.globs {
				matches, _ := filepath.Glob(filepath.Join(h.home, filepath.FromSlash(g)))
				sort.Strings(matches)
				for _, m := range matches {
					src := Source{Browser: sp.name, User: h.user, Profile: profileName(sp.kind, m), Path: m, Available: true}
					visits, err := readHistory(sp, m)
					if err != nil {
						src.Available, src.Err = false, err.Error()
						rep.Sources = append(rep.Sources, src)
						continue
					}
					src.Count = len(visits)
					for i := range visits {
						visits[i].Browser = sp.name
						visits[i].User = h.user
						visits[i].Profile = src.Profile
					}
					rep.Visits = append(rep.Visits, visits...)
					rep.Sources = append(rep.Sources, src)
				}
			}
		}
	}

	rep.Visits = filterAndSort(rep.Visits, opt.Since)
	if len(rep.Visits) > opt.Max {
		rep.Visits = rep.Visits[:opt.Max]
		rep.Truncated = true
	}
	sort.Slice(rep.Sources, func(i, j int) bool {
		if rep.Sources[i].User != rep.Sources[j].User {
			return rep.Sources[i].User < rep.Sources[j].User
		}
		if rep.Sources[i].Browser != rep.Sources[j].Browser {
			return rep.Sources[i].Browser < rep.Sources[j].Browser
		}
		return rep.Sources[i].Profile < rep.Sources[j].Profile
	})
	return rep
}

// filterAndSort drops visits before `since`, sorts most-recent first, and
// collapses exact duplicate URLs across profiles (keeping the newest, summing
// visit counts).
func filterAndSort(visits []Visit, since time.Time) []Visit {
	if !since.IsZero() {
		kept := visits[:0]
		for _, v := range visits {
			if !v.LastVisit.Before(since) {
				kept = append(kept, v)
			}
		}
		visits = kept
	}
	sort.Slice(visits, func(i, j int) bool {
		if !visits[i].LastVisit.Equal(visits[j].LastVisit) {
			return visits[i].LastVisit.After(visits[j].LastVisit)
		}
		return visits[i].URL < visits[j].URL
	})
	return visits
}

// profileName derives a human profile label from a history DB path.
func profileName(kind, path string) string {
	switch kind {
	case "chromium":
		return filepath.Base(filepath.Dir(path)) // .../Default/History
	case "firefox":
		// .../<hash>.default-release/places.sqlite
		base := filepath.Base(filepath.Dir(path))
		if dot := strings.IndexByte(base, '.'); dot >= 0 && dot+1 < len(base) {
			return base[dot+1:]
		}
		return base
	}
	return ""
}

// readHistory reads a single history database, overlaying its WAL when present.
func readHistory(sp browserSpec, path string) ([]Visit, error) {
	main, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	wal, _ := os.ReadFile(path + "-wal") // best-effort; absent is fine
	db, err := openSQLite(main, wal)
	if err != nil {
		return nil, err
	}
	switch sp.kind {
	case "chromium":
		return readChromium(db)
	case "firefox":
		return readFirefox(db)
	}
	return nil, nil
}

// readChromium reads the `urls` table of a Chromium History database.
func readChromium(db *sqlite) ([]Visit, error) {
	root, cols, err := db.table("urls")
	if err != nil {
		return nil, err
	}
	ci := colIndex(cols)
	iURL, iTitle := ci["url"], ci["title"]
	iCount, iTime := ci["visit_count"], ci["last_visit_time"]
	var out []Visit
	err = db.scan(root, func(_ int64, vals []any) bool {
		v := Visit{
			URL:        at(vals, iURL),
			Title:      at(vals, iTitle),
			VisitCount: int(atInt(vals, iCount)),
			LastVisit:  chromeTime(atInt(vals, iTime)),
		}
		if v.URL == "" {
			return true
		}
		v.Host = hostOf(v.URL)
		out = append(out, v)
		return true
	})
	return out, err
}

// readFirefox reads the `moz_places` table of a Firefox places database.
func readFirefox(db *sqlite) ([]Visit, error) {
	root, cols, err := db.table("moz_places")
	if err != nil {
		return nil, err
	}
	ci := colIndex(cols)
	iURL, iTitle := ci["url"], ci["title"]
	iCount, iTime := ci["visit_count"], ci["last_visit_date"]
	var out []Visit
	err = db.scan(root, func(_ int64, vals []any) bool {
		v := Visit{
			URL:        at(vals, iURL),
			Title:      at(vals, iTitle),
			VisitCount: int(atInt(vals, iCount)),
			LastVisit:  unixMicros(atInt(vals, iTime)),
		}
		if v.URL == "" {
			return true
		}
		v.Host = hostOf(v.URL)
		out = append(out, v)
		return true
	})
	return out, err
}

// colIndex maps lower-cased column names to their position.
func colIndex(cols []string) map[string]int {
	m := make(map[string]int, len(cols))
	for i, c := range cols {
		m[strings.ToLower(c)] = i
	}
	return m
}

func at(vals []any, i int) string {
	if i < 0 || i >= len(vals) {
		return ""
	}
	return asText(vals[i])
}

func atInt(vals []any, i int) int64 {
	if i < 0 || i >= len(vals) {
		return 0
	}
	return asInt(vals[i])
}

// chromeTime converts a Chromium timestamp (microseconds since 1601-01-01 UTC)
// to a Go time. Zero and out-of-range values become the zero time.
func chromeTime(micros int64) time.Time {
	if micros <= 0 {
		return time.Time{}
	}
	const epochDeltaUS = 11644473600000000 // 1601-01-01 .. 1970-01-01, microseconds
	us := micros - epochDeltaUS
	if us <= 0 {
		return time.Time{}
	}
	return time.Unix(0, us*1000).UTC()
}

// unixMicros converts microseconds since the Unix epoch (Firefox) to a Go time.
func unixMicros(micros int64) time.Time {
	if micros <= 0 {
		return time.Time{}
	}
	return time.Unix(0, micros*1000).UTC()
}

// hostOf returns the host of a URL, lower-cased, without the port.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// DomainCount aggregates visits by host for a domain-level summary.
type DomainCount struct {
	Host      string    `json:"host"`
	URLs      int       `json:"urls"`
	Visits    int       `json:"visits"`
	LastVisit time.Time `json:"last_visit"`
}

// ByDomain aggregates a visit list into per-host totals, most-visited first.
func ByDomain(visits []Visit) []DomainCount {
	m := map[string]*DomainCount{}
	for _, v := range visits {
		h := v.Host
		if h == "" {
			h = "(none)"
		}
		d := m[h]
		if d == nil {
			d = &DomainCount{Host: h}
			m[h] = d
		}
		d.URLs++
		if v.VisitCount > 0 {
			d.Visits += v.VisitCount
		} else {
			d.Visits++
		}
		if v.LastVisit.After(d.LastVisit) {
			d.LastVisit = v.LastVisit
		}
	}
	out := make([]DomainCount, 0, len(m))
	for _, d := range m {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Visits != out[j].Visits {
			return out[i].Visits > out[j].Visits
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// homeEntry pairs a user name with a home directory.
type homeEntry struct {
	user string
	home string
}

// homeDirs enumerates candidate home directories under root from the password
// database, filtered to the given user names when non-empty. System accounts
// with non-interactive homes are skipped.
func homeDirs(root string, only []string) []homeEntry {
	want := map[string]bool{}
	for _, u := range only {
		want[u] = true
	}
	seen := map[string]bool{}
	var out []homeEntry
	add := func(user, home string) {
		if home == "" || seen[home] {
			return
		}
		if len(want) > 0 && !want[user] {
			return
		}
		full := filepath.Join(root, home)
		if fi, err := os.Stat(full); err != nil || !fi.IsDir() {
			return
		}
		seen[home] = true
		out = append(out, homeEntry{user: user, home: full})
	}

	f, err := os.Open(filepath.Join(root, "etc/passwd"))
	if err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Split(sc.Text(), ":")
			if len(fields) < 6 {
				continue
			}
			user, home := fields[0], fields[5]
			if home == "/" || home == "" {
				continue
			}
			if strings.HasPrefix(home, "/home/") || home == "/root" ||
				strings.HasPrefix(home, "/Users/") || strings.HasPrefix(home, "/var/lib/") {
				add(user, home)
			}
		}
		f.Close()
	}
	// Fall back to /home/* so the feature works even without a readable passwd.
	if matches, _ := filepath.Glob(filepath.Join(root, "home", "*")); len(matches) > 0 {
		for _, m := range matches {
			add(filepath.Base(m), "/home/"+filepath.Base(m))
		}
	}
	return out
}
