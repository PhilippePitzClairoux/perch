package timeline

import "net/http"

// storeFor returns the timeline that a request is about: that of this device,
// or the one with the records of all devices if it names one, or "all".
func (s *Server) storeFor(r *http.Request) (st *Store, device string) {
	switch d := r.URL.Query().Get("device"); {
	case d == "":
		return s.store, ""
	case s.opt.Network == nil:
		return nil, d
	case d == "all":
		return s.opt.Network.Records(), ""
	default:
		return s.opt.Network.Records(), d
	}
}

// forDevice is storeFor for answers that need one.
func (s *Server) forDevice(w http.ResponseWriter, r *http.Request) (st *Store, device string, ok bool) {
	if st, device = s.storeFor(r); st == nil && r.URL.Query().Get("device") != "" {
		http.Error(w, "this is not the main device of a network", http.StatusNotFound)
		return nil, "", false
	}
	return st, device, true
}

func (s *Server) devices() DeviceList {
	if s.opt.Network == nil {
		return DeviceList{Devices: []Device{}}
	}
	return s.opt.Network.Devices()
}

func (s *Server) otherIncidents() []DeviceIncident {
	if s.opt.Network == nil {
		return nil
	}
	return s.opt.Network.Others()
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.devices()) }
