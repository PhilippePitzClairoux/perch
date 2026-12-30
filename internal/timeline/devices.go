package timeline

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/perch/perch/internal/incident"
)

// This file is about records of other devices, see internal/network.

// Origin says where a record of another device comes from: the timeline it was
// in, and its number there.
type Origin struct {
	Epoch string `json:"epoch"`
	Seq   uint64 `json:"seq"`
}

// Network is the network of devices that this one is in.
type Network interface {
	Devices() DeviceList
	// Records has the alerts and responses of all devices, this one included.
	// It is nil unless this is the main device.
	Records() *Store
	// Others returns the incidents of the other devices.
	Others() []DeviceIncident
}

// DeviceList describes the network.
type DeviceList struct {
	Role    string   `json:"role"` // main, member or "" for none
	Name    string   `json:"name"`
	Problem string   `json:"problem,omitempty"`
	Devices []Device `json:"devices"`
}

// Device is one of them.
type Device struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Self      bool      `json:"self,omitempty"`
	Main      bool      `json:"main,omitempty"`
	Online    bool      `json:"online"`
	Joined    time.Time `json:"joined,omitzero"`
	Last      time.Time `json:"last,omitzero"`
	Address   string    `json:"address,omitempty"`
	Version   string    `json:"version,omitempty"`
	Kernel    string    `json:"kernel,omitempty"`
	Skew      int       `json:"skew,omitempty"` // seconds that its clock is ahead
	Incidents int       `json:"incidents"`      // open ones
}

// DeviceIncident is an incident of another device.
type DeviceIncident struct {
	Device string `json:"device"`
	incident.Incident
}

// Dir returns the folder of the database, "" without one.
func (s *Store) Dir() string {
	if s == nil || s.log == nil {
		return ""
	}
	return s.dir
}

// LastSeq returns the number of the last record.
func (s *Store) LastSeq() uint64 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seq
}

// After returns up to max records that are no events, with numbers above from
// and up to to, the oldest first. next is where to continue.
func (s *Store) After(from, to uint64, since time.Time, max int) (recs []Record, next uint64, err error) {
	if s == nil || s.log == nil {
		return nil, to, nil
	}
	var raws [][]byte
	next = to
	err = s.log.Rows(func(r *sql.Rows) error {
		var seq uint64
		var raw []byte
		if err := r.Scan(&seq, &raw); err != nil {
			return err
		}
		if raws = append(raws, raw); len(raws) == max {
			next = seq
		}
		return nil
	}, `SELECT seq, raw FROM events WHERE seq > ? AND seq <= ? AND kind <> 'event' AND ts >= ? ORDER BY seq LIMIT ?`,
		int64(from), int64(to), since.UnixNano(), max)
	return decode(raws), next, err
}

// AppendFrom records what another device sent.
func (s *Store) AppendFrom(device string, from Origin, r Record) error {
	r.Device, r.Origin = device, &from
	return s.append(r)
}

// Origins returns the last record of every device.
func (s *Store) Origins() (map[string]Origin, error) {
	out := map[string]Origin{}
	err := s.log.Rows(func(r *sql.Rows) error {
		var raw []byte
		if err := r.Scan(&raw); err != nil {
			return err
		}
		var rec Record
		if json.Unmarshal(raw, &rec) == nil && rec.Origin != nil {
			out[rec.Device] = *rec.Origin
		}
		return nil
	}, `SELECT raw FROM events WHERE seq IN (SELECT max(seq) FROM events GROUP BY json_extract(CAST(raw AS TEXT), '$.device'))`)
	return out, err
}
