package timeline

import (
	"net/http"
	"strings"

	"github.com/perch/perch/internal/detect"
)

// Settings lets the console manage perch's configuration.
type Settings interface {
	View() any
	// Save changes settings (nil: back to the default) and describes the changes.
	Save(changes map[string]*string) ([]string, error)
	// Restart makes perch start again with the saved settings.
	Restart() error
}

var (
	metaSettings = detect.Meta{ID: "CONSOLE_SETTINGS_CHANGED", Name: "perch settings changed in the console", Severity: detect.SevInfo}
	metaRestart  = detect.Meta{ID: "CONSOLE_RESTART", Name: "perch restarted from the console", Severity: detect.SevInfo}
)

// settingsWriter returns who is asking, or answers the request if they may not
// change settings. Settings name programs that run as root and can turn off
// protections, so unlike the rest of the console they are read-only without
// sign-in.
func (s *Server) settingsWriter(w http.ResponseWriter, r *http.Request) (string, bool) {
	switch {
	case s.opt.Settings == nil:
		http.Error(w, "settings are not available", http.StatusServiceUnavailable)
	case r.Method != http.MethodPost:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	case s.gate == nil:
		http.Error(w, "settings can only be changed here when sign-in is on (gui-auth)", http.StatusForbidden)
	default:
		if name := s.gate.user(r.Header.Get(sessionHeader)); name != "" {
			return name, true
		}
		http.Error(w, "sign in required", http.StatusUnauthorized)
	}
	return "", false
}

// handleSettings returns the settings (GET) or changes some (POST
// {"set": {"name": "value", "other": null}}).
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if s.opt.Settings != nil && r.Method != http.MethodPost {
		writeJSON(w, map[string]any{"settings": s.opt.Settings.View(), "writable": s.gate != nil, "started": s.startedAt})
		return
	}
	who, ok := s.settingsWriter(w, r)
	if !ok {
		return
	}
	var req struct {
		Set map[string]*string `json:"set"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	done, err := s.opt.Settings.Save(req.Set)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(done) > 0 {
		s.gate.record(metaSettings, who+" changed settings: "+strings.Join(done, "; "))
	}
	writeJSON(w, map[string]any{"changed": len(done)})
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	who, ok := s.settingsWriter(w, r)
	if !ok {
		return
	}
	if err := s.opt.Settings.Restart(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.gate.record(metaRestart, who+" restarted perch")
	writeJSON(w, map[string]bool{"restarting": true})
}
