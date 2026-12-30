package network

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/perch/perch/internal/incident"
	"github.com/perch/perch/internal/timeline"
)

// Limits on what a device can send. A member may have been taken over, so the
// main device trusts nothing in there.
const (
	maxBatch     = 200     // records
	maxBody      = 8 << 20 // bytes
	maxRaw       = 256 << 10
	maxIncidents = 200 // per device
	maxSignals   = 300
	maxPerHour   = 20000 // records of a device
)

// Info describes a device.
type Info struct {
	Name    string    `json:"name"`
	Version string    `json:"version"`
	Kernel  string    `json:"kernel"`
	Time    time.Time `json:"time"` // by its clock
}

type joinRequest struct {
	Secret []byte `json:"secret"`
	Info   Info   `json:"info"`
}

type joinReply struct {
	Name string `json:"name"` // that the device got
	Main string `json:"main"`
}

// push is what a member sends. Without records it asks how far the main device
// has come.
type push struct {
	Info Info `json:"info"`
	// Epoch names the timeline that the numbers of the records belong to. They
	// start again when a device gets a new one.
	Epoch     string              `json:"epoch"`
	Records   []timeline.Record   `json:"records,omitempty"`
	Incidents []incident.Incident `json:"incidents,omitempty"`
}

type pushReply struct {
	Have uint64 `json:"have"` // the last record of the epoch that is stored
}

var (
	severities = []string{"", "info", "low", "medium", "high", "critical"}
	technique  = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	ruleID     = regexp.MustCompile(`^[\w .:/()+-]{1,200}$`)
	epochName  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func techniques(ids []string) []string {
	ids = slices.DeleteFunc(slices.Clone(ids), func(s string) bool { return !technique.MatchString(s) })
	return ids[:min(len(ids), 20)]
}

// checkRecord makes sure that a record is one that the console can show.
func checkRecord(r *timeline.Record, now time.Time) error {
	switch {
	case !slices.Contains([]string{timeline.KindAlert, timeline.KindResponse, timeline.KindPreview}, r.Kind):
		return fmt.Errorf("records of kind %q are not taken", cut(r.Kind, 20))
	case !slices.Contains(severities, r.Severity):
		return errors.New("unknown severity")
	case !ruleID.MatchString(r.Type):
		return errors.New("unusable type")
	case len(r.Raw) > maxRaw || len(r.Raw) > 0 && !json.Valid(r.Raw):
		return errors.New("unusable content")
	}
	if r.Time.IsZero() || r.Time.After(now.Add(24*time.Hour)) {
		r.Time = now // its clock is wrong
	}
	r.Comm, r.Summary, r.MITRE = cut(r.Comm, 64), cut(r.Summary, 4096), techniques(r.MITRE)
	return nil
}

func checkIncident(i *incident.Incident) error {
	if i.ID <= 0 || !slices.Contains(severities[1:], i.Severity) ||
		!slices.Contains([]string{incident.Open, incident.Resolved, incident.Harmless}, i.Status) {
		return errors.New("unusable incident")
	}
	i.Title, i.Links = cut(i.Title, 500), nil
	i.Signals = i.Signals[:min(len(i.Signals), maxSignals)]
	for n := range i.Signals {
		s := &i.Signals[n]
		if !slices.Contains(severities[1:], s.Severity) {
			return errors.New("unknown severity")
		}
		s.Rule, s.Name, s.Message, s.Comm = cut(s.Rule, 200), cut(s.Name, 200), cut(s.Message, 1000), cut(s.Comm, 64)
		s.Kind, s.Why, s.MITRE = cut(s.Kind, 20), cut(s.Why, 300), techniques(s.MITRE)
	}
	short := func(l []string) []string {
		l = l[:min(len(l), 32)]
		for n := range l {
			l[n] = cut(l[n], 200)
		}
		return l
	}
	i.Tactics, i.Kinds, i.Chain = short(i.Tactics), short(i.Kinds), short(i.Chain)
	return nil
}
