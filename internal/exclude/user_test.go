package exclude

import (
	"testing"

	"github.com/perch/perch/internal/event"
)

func TestUserContainer(t *testing.T) {
	mine := &event.Containment{ID: "0123456789abcdef", Name: "game", Image: "reg.io/valheim:1", Owner: 1000}
	other := *mine
	other.Owner = 1001
	roots := *mine
	roots.Owner, roots.Verified = 0, true
	unknown := *mine
	unknown.Owner = 0
	for _, c := range []struct {
		pat  string
		in   *event.Containment
		want bool
	}{
		{"user=1000:reg.io/valheim:1", mine, true},
		{"user=1000:reg.io/valheim", mine, true},
		{"user=1000:game", mine, true},
		{"user=1000:0123456789ab", mine, true},
		{"user=1000:*", mine, true},
		{"user=1000:other", mine, false},
		{"user=1000:game", &other, false},
		{"user=1000:game", &roots, false},
		{"user=1000:game", &unknown, false},
		{"user=1000:game", nil, false},
		{"user=0:game", &unknown, false},
		// Without the user, only what root set up counts.
		{"game", mine, false},
		{"*", mine, false},
		{"game", &roots, true},
	} {
		e := Exclusion{Exe: []string{"/opt/game"}, Container: []string{c.pat}}
		if got := e.matches(Subject{Exe: "/opt/game", Container: c.in}); got != c.want {
			t.Errorf("%s in %+v: %v", c.pat, c.in, got)
		}
	}
	if (Exclusion{Container: []string{"user=1000:*"}}).Validate() == nil {
		t.Error("everything a user runs in containers can be silenced")
	}
}
