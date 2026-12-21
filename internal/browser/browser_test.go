package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// readFixture reads a history DB fixture plus its -wal sidecar if present.
func readFixture(t *testing.T, name string) *sqlite {
	t.Helper()
	p := filepath.Join("testdata", name)
	main, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	wal, _ := os.ReadFile(p + "-wal")
	db, err := openSQLite(main, wal)
	if err != nil {
		t.Fatalf("openSQLite %s: %v", name, err)
	}
	return db
}

func TestReadChromium(t *testing.T) {
	db := readFixture(t, "chrome_history.db")
	visits, err := readChromium(db)
	if err != nil {
		t.Fatalf("readChromium: %v", err)
	}
	if len(visits) != 3 {
		t.Fatalf("got %d visits, want 3", len(visits))
	}
	byHost := map[string]Visit{}
	for _, v := range visits {
		byHost[v.Host] = v
	}
	ex, ok := byHost["example.com"]
	if !ok {
		t.Fatalf("example.com not found; hosts=%v", byHost)
	}
	if ex.Title != "Example Domain" || ex.VisitCount != 5 {
		t.Errorf("example.com: title=%q count=%d", ex.Title, ex.VisitCount)
	}
	want := time.Date(2021, 6, 1, 12, 0, 0, 0, time.UTC)
	if !ex.LastVisit.Equal(want) {
		t.Errorf("example.com last visit = %v, want %v", ex.LastVisit, want)
	}
	// The long URL exercises the overflow-page chain.
	var long *Visit
	for i := range visits {
		if strings.Contains(visits[i].URL, "verylong") {
			long = &visits[i]
		}
	}
	if long == nil {
		t.Fatal("overflow (long) URL not read")
	}
	if len(long.URL) < 5000 {
		t.Errorf("overflow URL truncated: len=%d", len(long.URL))
	}
	if long.Host != "" && !strings.HasSuffix(long.Host, ".example.org") {
		t.Errorf("overflow host = %q", long.Host)
	}
}

func TestReadFirefox(t *testing.T) {
	db := readFixture(t, "firefox_places.sqlite")
	visits, err := readFirefox(db)
	if err != nil {
		t.Fatalf("readFirefox: %v", err)
	}
	if len(visits) != 2 {
		t.Fatalf("got %d visits, want 2", len(visits))
	}
	var moz *Visit
	for i := range visits {
		if visits[i].Host == "mozilla.org" {
			moz = &visits[i]
		}
	}
	if moz == nil {
		t.Fatal("mozilla.org not found")
	}
	if moz.VisitCount != 7 {
		t.Errorf("mozilla visit_count = %d, want 7", moz.VisitCount)
	}
	want := time.Date(2022, 1, 10, 10, 0, 0, 0, time.UTC)
	if !moz.LastVisit.Equal(want) {
		t.Errorf("mozilla last visit = %v, want %v", moz.LastVisit, want)
	}
}

// TestReadWAL proves the reader sees a row that is committed only in the
// write-ahead log (as happens while a browser is running) and still sees the
// row checkpointed into the main database.
func TestReadWAL(t *testing.T) {
	db := readFixture(t, "chrome_wal.db")
	if db.wal == nil {
		t.Fatal("WAL overlay not built; fixture missing its -wal sidecar?")
	}
	visits, err := readChromium(db)
	if err != nil {
		t.Fatalf("readChromium: %v", err)
	}
	hosts := map[string]bool{}
	for _, v := range visits {
		hosts[v.Host] = true
	}
	if !hosts["committed-to-main.example"] {
		t.Error("row checkpointed into main DB not read")
	}
	if !hosts["only-in-wal.example"] {
		t.Error("row present only in the WAL not read")
	}
}

// TestReadWALIgnoredWithoutSidecar confirms that, without the -wal file, only
// the checkpointed main-DB row is visible — i.e. the overlay is what surfaces
// the WAL-only row above.
func TestReadWALIgnoredWithoutSidecar(t *testing.T) {
	main, err := os.ReadFile(filepath.Join("testdata", "chrome_wal.db"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := openSQLite(main, nil)
	if err != nil {
		t.Fatal(err)
	}
	visits, err := readChromium(db)
	if err != nil {
		t.Fatalf("readChromium: %v", err)
	}
	for _, v := range visits {
		if v.Host == "only-in-wal.example" {
			t.Fatal("WAL-only row visible without the -wal sidecar")
		}
	}
}

func TestColumnsFromDDL(t *testing.T) {
	ddl := `CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,` +
		`title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,` +
		`last_visit_time INTEGER NOT NULL, PRIMARY KEY(id))`
	cols := columnsFromDDL(ddl)
	want := []string{"id", "url", "title", "visit_count", "last_visit_time"}
	if len(cols) != len(want) {
		t.Fatalf("cols=%v want %v", cols, want)
	}
	for i := range want {
		if cols[i] != want[i] {
			t.Errorf("col %d = %q, want %q", i, cols[i], want[i])
		}
	}
}

func TestVarint(t *testing.T) {
	cases := []struct {
		b    []byte
		want uint64
		n    int
	}{
		{[]byte{0x00}, 0, 1},
		{[]byte{0x7f}, 127, 1},
		{[]byte{0x81, 0x00}, 128, 2},
		{[]byte{0x82, 0x2c}, 300, 2},
	}
	for _, c := range cases {
		got, n := uvarint(c.b)
		if got != c.want || n != c.n {
			t.Errorf("uvarint(% x) = (%d,%d), want (%d,%d)", c.b, got, n, c.want, c.n)
		}
	}
}

func TestChromeTime(t *testing.T) {
	// 13265510400000000 µs since 1601 == 2021-05-01T00:00:00Z? verify round-trip
	want := time.Date(2021, 6, 1, 12, 0, 0, 0, time.UTC)
	micros := want.UnixNano()/1000 + 11644473600000000
	got := chromeTime(micros)
	if !got.Equal(want) {
		t.Errorf("chromeTime = %v, want %v", got, want)
	}
	if !chromeTime(0).IsZero() {
		t.Error("chromeTime(0) should be zero time")
	}
}

func TestByDomain(t *testing.T) {
	now := time.Now()
	visits := []Visit{
		{URL: "https://a.com/1", Host: "a.com", VisitCount: 3, LastVisit: now},
		{URL: "https://a.com/2", Host: "a.com", VisitCount: 1, LastVisit: now.Add(-time.Hour)},
		{URL: "https://b.com/", Host: "b.com", VisitCount: 10, LastVisit: now.Add(-2 * time.Hour)},
	}
	d := ByDomain(visits)
	if len(d) != 2 {
		t.Fatalf("got %d domains, want 2", len(d))
	}
	if d[0].Host != "b.com" || d[0].Visits != 10 { // most visits first
		t.Errorf("top domain = %+v", d[0])
	}
	if d[1].Host != "a.com" || d[1].URLs != 2 || d[1].Visits != 4 {
		t.Errorf("a.com = %+v", d[1])
	}
}

func TestCollectFromFakeRoot(t *testing.T) {
	// Build a fake filesystem root with a passwd file and a Chrome profile.
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "etc"))
	if err := os.WriteFile(filepath.Join(root, "etc/passwd"),
		[]byte("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prof := filepath.Join(root, "home/alice/.config/google-chrome/Default")
	mustMkdir(t, prof)
	src, err := os.ReadFile(filepath.Join("testdata", "chrome_history.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prof, "History"), src, 0o644); err != nil {
		t.Fatal(err)
	}

	rep := Collect(Options{Root: root})
	if len(rep.Visits) == 0 {
		t.Fatalf("no visits collected; sources=%+v", rep.Sources)
	}
	foundSrc := false
	for _, s := range rep.Sources {
		if s.Browser == "Chrome" && s.User == "alice" && s.Available {
			foundSrc = true
		}
	}
	if !foundSrc {
		t.Errorf("expected an available Chrome source for alice; got %+v", rep.Sources)
	}
	for _, v := range rep.Visits {
		if v.User != "alice" || v.Browser != "Chrome" {
			t.Errorf("visit not attributed: %+v", v)
		}
	}

	// User filter excludes everyone else.
	if r2 := Collect(Options{Root: root, Users: []string{"bob"}}); len(r2.Visits) != 0 {
		t.Errorf("user filter leaked %d visits", len(r2.Visits))
	}
	// Since filter keeps only recent visits (all fixtures are from 2021).
	if r3 := Collect(Options{Root: root, Since: time.Now()}); len(r3.Visits) != 0 {
		t.Errorf("since filter leaked %d visits", len(r3.Visits))
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "browser.json")
	rep := Report{
		Collected: time.Now().Round(time.Second),
		Visits:    []Visit{{URL: "https://x.com/", Host: "x.com", Browser: "Chrome"}},
	}
	if err := Save(p, rep); err != nil {
		t.Fatal(err)
	}
	// Save compresses to <path>.gz with 0600 perms.
	gzPath := p + ".gz"
	fi, err := os.Stat(gzPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stat %v mode=%v (want 0600 at %s)", err, fi.Mode().Perm(), gzPath)
	}
	if b, _ := os.ReadFile(gzPath); len(b) < 2 || b[0] != 0x1f || b[1] != 0x8b {
		t.Errorf("%s is not gzip", gzPath)
	}
	got, ok := Load(p)
	if !ok || len(got.Visits) != 1 || got.Visits[0].URL != "https://x.com/" {
		t.Errorf("Load = %+v ok=%v", got, ok)
	}
	if _, ok := Load(filepath.Join(dir, "nope.json")); ok {
		t.Error("Load of missing file returned ok")
	}
}

func mustMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}
