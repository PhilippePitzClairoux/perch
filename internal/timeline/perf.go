package timeline

import (
	"net/http"

	"github.com/perch/perch/internal/perfmon"
)

// handlePerf reports what perch itself costs. Asking has the kernel time the
// eBPF programs for a short while; see perfmon.
func (s *Server) handlePerf(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.opt.Perf == nil {
		http.Error(w, "performance figures are not available", http.StatusNotFound)
		return
	}
	db := s.store.DiskStats()
	writeJSON(w, struct {
		perfmon.Report
		DB map[string]int64 `json:"db"`
	}{s.opt.Perf.Report(), map[string]int64{"records": db.Records, "active_bytes": db.ActiveBytes, "sealed_bytes": db.SealedBytes}})
}
