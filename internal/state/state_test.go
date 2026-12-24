package state

import (
	"testing"
	"time"
)

type part struct {
	V   int
	gap Gap
	got bool
}

func (*part) StateName() string { return "p" }
func (p *part) SaveState() any  { return p.V }
func (p *part) LoadState(read func(any) error, g Gap) error {
	p.gap, p.got = g, true
	return read(&p.V)
}

func TestRoundTrip(t *testing.T) {
	s := New(Doc{})
	first := &part{V: 7}
	s.Add(first)
	if first.got {
		t.Error("restored from nothing")
	}
	d := s.Doc()
	later := d.Saved.Add(time.Hour)
	for _, c := range []struct {
		name string
		now  time.Time
		boot string
		want int
		same bool
	}{
		{"same boot", later, d.Boot, 7, true},
		{"rebooted", later, "another", 7, false},
		{"unknown boot", later, "", 7, false},
		{"too old", d.Saved.Add(maxAge + time.Hour), "another", 0, false},
	} {
		p := &part{}
		newSet(d, c.now, c.boot).Add(p)
		if p.V != c.want || p.gap.SameBoot != c.same {
			t.Errorf("%s: %+v", c.name, p)
		}
		if c.want != 0 && p.gap.Away() != time.Hour {
			t.Errorf("%s: away %s", c.name, p.gap.Away())
		}
	}
	d.Parts["p"] = []byte(`"text"`) // must not stop perch
	New(d).Add(&part{})
	d.Version = 99
	p := &part{}
	New(d).Add(p)
	if p.got {
		t.Error("restored from another version")
	}
}

func TestPast(t *testing.T) {
	now := time.Now()
	g := Gap{Now: now}
	if !g.Past(now.Add(time.Hour)).Equal(now) || !g.Past(now.Add(-time.Hour)).Equal(now.Add(-time.Hour)) {
		t.Error("only times in the future are limited")
	}
}
