package rules

import (
	"testing"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestContainerFields(t *testing.T) {
	ev := &event.Exec{Header: event.Header{PID: 1, Container: &event.Containment{ID: "abc", Name: "web", Verified: true}}}
	r := &resolver{ev: ev, ctx: &detect.Ctx{Procs: proc.NewTable()}}
	for f, want := range map[string]any{"container_id": "abc", "container_name": "web", "container_image": nil} {
		if !validField("exec", f) {
			t.Errorf("%s not valid", f)
		}
		if v, ok := r.get(f); ok != (want != nil) || ok && v != want {
			t.Errorf("%s = %v, %v", f, v, ok)
		}
	}
	// Whoever set up an unverified container chose its name.
	ev.Container = &event.Containment{ID: "abc", Name: "web", Image: "x", Owner: 1000}
	for f, want := range map[string]bool{"container_id": true, "container_name": false, "container_image": false} {
		r = &resolver{ev: ev, ctx: r.ctx}
		if v, ok := r.get(f); ok != want {
			t.Errorf("unverified %s = %v, %v", f, v, ok)
		}
	}
	ev.Container = nil
	r = &resolver{ev: ev, ctx: r.ctx}
	if v, ok := r.get("container_id"); ok {
		t.Errorf("on the host: %v", v)
	}
}
