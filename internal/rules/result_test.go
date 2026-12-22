package rules

import (
	"testing"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func TestResultFields(t *testing.T) {
	ret := int64(-1)
	c := &detect.Ctx{Procs: proc.NewTable()}
	for _, ev := range []event.Event{&event.Syscall{Ret: &ret}, &event.File{Ret: &ret}} {
		r := &resolver{ev: ev, ctx: c}
		if v, _ := r.get("ret"); v != int64(-1) {
			t.Errorf("%T: ret = %v", ev, v)
		}
		if v, _ := r.get("success"); v != false {
			t.Errorf("%T: success = %v", ev, v)
		}
	}
	r := &resolver{ev: &event.Syscall{Name: "init_module"}, ctx: c}
	if _, ok := r.get("success"); ok {
		t.Error("success is set although the result is not known")
	}
	if got := expand("{module}: {status}", r, 0); got != "(name unknown): result unknown" {
		t.Errorf("message = %q", got)
	}
}
