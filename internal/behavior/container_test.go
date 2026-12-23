package behavior

import (
	"testing"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestProfileKeyByContainer(t *testing.T) {
	for _, c := range []struct {
		ct   *event.Containment
		want string
	}{
		{nil, "/bin/x"},
		{&event.Containment{ID: "1", Image: "nginx:1", Verified: true}, "image:nginx:1:/bin/x"},
		{&event.Containment{ID: "1", Verified: true}, ""},
		{&event.Containment{ID: "1", Image: "nginx:1"}, "/bin/x"}, // could be fake
		{&event.Containment{ID: "1", Image: "nginx:1", Owner: 1000}, "user=1000:image:nginx:1:/bin/x"},
		{&event.Containment{ID: "1", Owner: 1000}, ""},
	} {
		if got := profKey(proc.Process{Exe: "/bin/x", Container: c.ct}); got != c.want {
			t.Errorf("%+v: %q, want %q", c.ct, got, c.want)
		}
	}
}
