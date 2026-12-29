package timeline

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/incident"
)

// Incidents are made from the timeline too, and can be closed in the console.
func TestIncidents(t *testing.T) {
	st, err := New(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	for i, rule := range []string{"SHELL", "TMP"} {
		a := detect.Alert{Time: now.Add(time.Duration(i-5) * time.Second), Rule: detect.Meta{ID: rule, Name: rule}, Severity: detect.SevHigh, PID: 11, Comm: "sh",
			AncestryInfo: []detect.ProcInfo{{PID: 11, Exe: "/bin/sh"}, {PID: 10, Exe: "/usr/sbin/nginx"}, {PID: 1}}}
		st.AppendAlert(a)
	}
	tr, _ := incident.New("", 1)
	if err := st.RecentAlerts(now.Add(-time.Hour), 100, tr.Add); err != nil {
		t.Fatal(err)
	}
	mark := func() Attention {
		w := httptest.NewRecorder()
		NewServer(st, "127.0.0.1:0", Options{Incidents: tr}).srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1/api/attention", nil))
		var got map[string]Attention
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got["incidents"]
	}
	if m := mark(); m != (Attention{1, "1 incident open", true}) {
		t.Errorf("mark: %+v", m)
	}
	call := func(method, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "http://127.0.0.1/api/incidents", strings.NewReader(body))
		r.Header.Set("X-Perch", "1")
		NewServer(st, "127.0.0.1:0", Options{Incidents: tr}).srv.Handler.ServeHTTP(w, r)
		return w
	}
	if b := call(http.MethodGet, "").Body.String(); !strings.Contains(b, `"title":"nginx: SHELL, and 1 more"`) {
		t.Fatalf("incidents: %s", b)
	}
	if w := call(http.MethodPost, `{"id":1,"status":"resolved"}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"resolved"`) {
		t.Errorf("close: %d %s", w.Code, w.Body)
	}
	if m := mark(); m.Count != 0 {
		t.Errorf("still marked: %+v", m)
	}
	if w := call(http.MethodPost, `{"id":5,"status":"resolved"}`); w.Code != http.StatusBadRequest {
		t.Errorf("unknown incident: %d", w.Code)
	}
}
