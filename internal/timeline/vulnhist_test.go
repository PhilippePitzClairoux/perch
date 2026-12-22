package timeline

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestVulnHistPersistRoundTrip checks the scan-total time series survives a
// save/load cycle through the gzip doc.
func TestVulnHistPersistRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vulnhist.json.gz")
	in := []vulnHistPoint{
		{At: time.Unix(1000, 0), Total: 3, Summary: map[string]int{"high": 2, "low": 1}},
		{At: time.Unix(2000, 0), Total: 1, Summary: map[string]int{"low": 1}},
	}
	if err := saveVulnHist(path, in); err != nil {
		t.Fatal(err)
	}
	out, ok := loadVulnHist(path)
	if !ok {
		t.Fatal("loadVulnHist: not ok")
	}
	if len(out) != 2 || out[0].Total != 3 || out[1].Summary["low"] != 1 {
		t.Fatalf("round-trip mismatch: %+v", out)
	}
}

// TestVulnHistLoadedOnNewServer checks a server restores the persisted series.
func TestVulnHistLoadedOnNewServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vulnhist.json.gz")
	if err := saveVulnHist(path, []vulnHistPoint{{At: time.Unix(1, 0), Total: 5, Summary: map[string]int{"critical": 5}}}); err != nil {
		t.Fatal(err)
	}
	st, err := New(Config{Dir: filepath.Join(t.TempDir(), "db"), Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewServer(st, "", Options{VulnHistPath: path})
	if len(s.vulnHist) != 1 || s.vulnHist[0].Total != 5 {
		t.Fatalf("history not restored: %+v", s.vulnHist)
	}
}

// TestHandleVulnHistorySinceFilter checks the ?since cutoff on the endpoint.
func TestHandleVulnHistorySinceFilter(t *testing.T) {
	st, err := New(Config{Dir: filepath.Join(t.TempDir(), "db"), Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewServer(st, "", Options{})
	s.vulnHist = []vulnHistPoint{
		{At: time.Unix(100, 0), Total: 1, Summary: map[string]int{"low": 1}},
		{At: time.Unix(300, 0), Total: 2, Summary: map[string]int{"high": 2}},
	}

	// No filter: both points.
	rec := httptest.NewRecorder()
	s.handleVulnHistory(rec, httptest.NewRequest("GET", "/api/vulns/history", nil))
	var all struct {
		Points []vulnHistPoint `json:"points"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Points) != 2 {
		t.Fatalf("want 2 points, got %d", len(all.Points))
	}

	// since cutoff between the two: only the later point.
	rec = httptest.NewRecorder()
	since := time.Unix(200, 0).UnixNano()
	s.handleVulnHistory(rec, httptest.NewRequest("GET", "/api/vulns/history?since="+strconv.FormatInt(since, 10), nil))
	var filtered struct {
		Points []vulnHistPoint `json:"points"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil {
		t.Fatal(err)
	}
	if len(filtered.Points) != 1 || filtered.Points[0].Total != 2 {
		t.Fatalf("since filter wrong: %+v", filtered.Points)
	}
}
