package timeline

import (
	"fmt"
	"net/http"
)

// Attention is a problem that the console marks on the page about it.
type Attention struct {
	Count uint64 `json:"count"` // 0 if all is well
	Text  string `json:"text"`
}

// handleAttention reports the problems by page. The console asks regularly, so
// it uses only what is known already; in particular it does not have the eBPF
// programs timed, as /api/perf does.
func (s *Server) handleAttention(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var failed, critical uint64
	for _, e := range s.opt.Signatures.Report().Engines {
		failed += uint64(e.Failed)
	}
	s.vulnMu.Lock()
	if s.vulnRep != nil {
		critical = uint64(s.vulnRep.Summary["critical"])
	}
	s.vulnMu.Unlock()
	lost := s.opt.Perf.Lost()
	review := s.opt.Apps.ToReview()
	severe := s.opt.Incidents.Severe()
	writeJSON(w, map[string]Attention{
		"signatures": {failed, problem(failed, "signature", "signatures", "could not be loaded")},
		"deps":       {critical, problem(critical, "critical vulnerability", "critical vulnerabilities", "known")},
		"incidents":  {severe, problem(severe, "severe incident", "severe incidents", "open")},
		"apps":       {review, problem(review, "application", "applications", "to review")},
		"perf":       {lost, problem(lost, "event", "events", "lost")},
	})
}

func problem(n uint64, one, many, what string) string {
	if n != 1 {
		one = many
	}
	return fmt.Sprintf("%d %s %s", n, one, what)
}
