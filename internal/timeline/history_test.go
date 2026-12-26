package timeline

import (
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
)

func TestAlertHistory(t *testing.T) {
	s, err := New(Config{Dir: t.TempDir(), Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Now().Add(-time.Hour)
	for i, a := range []detect.Alert{
		{Exe: "/a", Severity: detect.SevHigh, AncestryInfo: []detect.ProcInfo{{PID: 10, Exe: "/a"}, {PID: 9, Exe: "/bin/sh"}}},
		{Exe: "/b", Severity: detect.SevHigh, Excluded: true},
		{Exe: "/c", Severity: detect.SevInfo},
		{Exe: "/d", Severity: detect.SevLow, Container: &event.Containment{ID: "x", Image: "img"}},
	} {
		a.Time, a.PID, a.Rule = at.Add(time.Duration(i)*time.Second), uint32(10+i), detect.Meta{ID: "R"}
		s.AppendAlert(a)
	}
	s.AppendResponse("would kill", "would kill /a", 10, nil, struct{}{})
	var got []string
	err = s.AlertHistory(100, func(a *detect.Alert, since time.Time) {
		if since.Sub(at).Abs() > time.Second || a.Rule.ID != "R" || a.PID < 10 || a.Time.Before(at.Add(-time.Second)) {
			t.Errorf("%+v since %v", a, since)
		}
		if a.Exe == "/a" && (len(a.AncestryInfo) != 2 || a.AncestryInfo[1].Exe != "/bin/sh") {
			t.Errorf("parents: %+v", a.AncestryInfo)
		}
		name := a.Exe
		if a.Container != nil {
			name += "@" + a.Container.Image
		}
		got = append(got, name)
	})
	if err != nil || len(got) != 2 || got[0] != "/a" || got[1] != "/d@img" {
		t.Errorf("%v %v", got, err)
	}
	if r := s.Query(Filter{Kinds: []string{KindPreview}}); len(r.Records) != 1 || r.Records[0].Type != "would kill" {
		t.Errorf("%+v", r)
	}
}
