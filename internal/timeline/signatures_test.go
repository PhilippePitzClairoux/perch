package timeline

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/rules"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/sigstatus"
)

func TestSignaturesAPI(t *testing.T) {
	rule := filepath.Join(t.TempDir(), "r.yml")
	os.WriteFile(rule, []byte("id: MY_RULE\nname: Mine\nseverity: high\nevent: exec\ndetection:\n  a: {comm: x}\n  condition: a\n"), 0o644)
	set, err := rules.Load([]string{rule})
	if err != nil {
		t.Fatal(err)
	}
	tr := sigstatus.New(sigstatus.Config{RulePaths: []string{rule}, Scan: true})
	tr.SetRules(set)

	for name, cfg := range map[string]Config{"memory": {Max: 100}, "database": {Max: 100, Dir: t.TempDir()}} {
		t.Run(name, func(t *testing.T) {
			st, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			at := time.Now().Truncate(time.Millisecond)
			for i := range 3 {
				st.AppendAlert(detect.Alert{Time: at.Add(time.Duration(i) * time.Second), Rule: set.Rules[0].Meta(), Excluded: i == 2})
			}
			st.AppendAlert(detect.Alert{Time: at, Rule: scan.MetaClamAV,
				Details: map[string]any{"signature": "Unix.Bad-1", "path": "/tmp/bad"}})

			h := NewServer(st, "127.0.0.1:0", Options{Signatures: tr}).srv.Handler
			get := func(method string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, "http://127.0.0.1/api/signatures", nil)
				r.Header.Set("X-Perch", "1")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			var got struct {
				sigstatus.Report
				Hits      HitCounts `json:"hits"`
				ClamHits  []ClamHit `json:"clam_hits"`
				HitsError bool      `json:"hits_error"`
			}
			if err := json.Unmarshal(get(http.MethodGet).Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Engines) != 4 || len(got.Rules) != 1 || got.HitsError {
				t.Fatalf("%+v", got)
			}
			c := got.Hits.Rules["MY_RULE"]
			if c.Alerts != 2 || c.Excluded != 1 || !c.Last.Equal(at.Add(2*time.Second)) || !got.Hits.Since.Equal(at) {
				t.Fatalf("hits: %+v since %v", c, got.Hits.Since)
			}
			if got.Hits.Database != (name == "database") {
				t.Fatal("wrong scope")
			}
			if len(got.ClamHits) != 1 || got.ClamHits[0].Signature != "Unix.Bad-1" || got.ClamHits[0].Path != "/tmp/bad" {
				t.Fatalf("clam: %+v", got.ClamHits)
			}
			if w := get(http.MethodPost); w.Code != http.StatusMethodNotAllowed {
				t.Fatalf("POST = %d", w.Code)
			}
		})
	}
}

func TestRuleAPI(t *testing.T) {
	dir := t.TempDir()
	const sigma = "title: %s\nid: %s\n%slevel: high\ntags: [attack.t1611]\nlogsource: {product: linux, category: process_creation}\n" +
		"detection:\n  a: {CommandLine|contains: x}\n  condition: a\n"
	os.WriteFile(filepath.Join(dir, "a.yml"), fmt.Appendf(nil, sigma, "Told", "11111111-0000-0000-0000-000000000000", "description: What it means.\nfalsepositives: [Unknown, Backups]\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.yml"), fmt.Appendf(nil, sigma, "Untold", "22222222-0000-0000-0000-000000000000", ""), 0o644)
	set, err := rules.LoadSigma([]string{dir}, rules.SigmaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tr := sigstatus.New(sigstatus.Config{})
	tr.SetRules(set)
	st, err := New(Config{Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := NewServer(st, "127.0.0.1:0", Options{Signatures: tr}).srv.Handler
	for id, want := range map[string][2]string{
		"SIGMA-11111111-0000-0000-0000-000000000000": {"Told", "What it means. Attackers do this to get root or other extra rights. [Backups]"},
		"SIGMA-22222222-0000-0000-0000-000000000000": {"Untold", "did not describe it. Attackers do this to get root"},
		"SIGMA-gone":     {"", "not loaded any more"},
		"USERNS_CREATE":  {"", "user namespace"},
		"YARA_MATCH:foo": {"", "YARA rule"},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/rule?mitre=T1068&id="+id, nil)
		r.Header.Set("X-Perch", "1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var got struct {
			Name, Description, Why string
			Harmless               []string
			Techniques             []technique
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Name != want[0] || !strings.Contains(fmt.Sprint(got.Description, " ", got.Why, " ", got.Harmless), want[1]) {
			t.Errorf("%s: %+v", id, got)
		}
		technique := technique{"T1068", "Exploitation for Privilege Escalation"} // from the alert
		if got.Name != "" {
			technique.ID, technique.Name = "T1611", "Escape to Host" // from the rule
		}
		if len(got.Techniques) != 1 || got.Techniques[0] != technique {
			t.Errorf("%s: %+v", id, got.Techniques)
		}
	}
}
