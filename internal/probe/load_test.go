package probe

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// TestProgramsLoad passes each program through the verifier of this kernel. It
// needs root. At run time, a rejected one only causes a warning.
func TestProgramsLoad(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := loadPerch()
	if err != nil {
		t.Fatal(err)
	}
	for name := range spec.Programs {
		one := spec.Copy()
		for n := range one.Programs {
			if n != name {
				delete(one.Programs, n)
			}
		}
		coll, err := ebpf.NewCollection(one)
		if err == nil {
			coll.Close()
			continue
		}
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			ve.Log = ve.Log[max(0, len(ve.Log)-20):]
			t.Errorf("%s: %+v", name, ve)
		} else if !errors.Is(err, ebpf.ErrNotSupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
