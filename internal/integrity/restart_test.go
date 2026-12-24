package integrity

import (
	"encoding/json"
	"testing"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/state"
)

// A module that loads at boot before perch does is noticed by comparison.
func TestTaintAcrossReboot(t *testing.T) {
	const unsigned, proprietary = 1 << 13, 1 << 0
	for _, c := range []struct {
		old, now uint64
		want     bool
	}{{proprietary, proprietary | unsigned, true}, {proprietary | unsigned, proprietary, false}, {unsigned, unsigned, false}} {
		old := New(Config{}, nil)
		old.taint = c.old
		raw, _ := json.Marshal(old.SaveState())
		s := &sink{got: map[string]*detect.Finding{}}
		m := New(Config{}, s.raise)
		m.taint = c.now
		if err := m.LoadState(func(v any) error { return json.Unmarshal(raw, v) }, state.Gap{}); err != nil {
			t.Fatal(err)
		}
		if f := s.got[MetaTaint.ID]; (f != nil) != c.want || f != nil && f.Severity != detect.SevHigh {
			t.Errorf("%b then %b: %+v", c.old, c.now, f)
		}
		if got := m.SaveState().(savedKernel).Taint; got != c.old|c.now {
			t.Errorf("remembers %b", got)
		}
	}
}
