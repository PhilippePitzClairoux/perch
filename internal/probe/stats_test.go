package probe

import "testing"

// The kernel cuts names short, so two programs must not become the same.
func TestSections(t *testing.T) {
	got := Sections()
	want := 0
	for _, load := range []func() (map[string]bool, error){programNames(true), programNames(false)} {
		names, err := load()
		if err != nil {
			t.Fatal(err)
		}
		want += len(names)
	}
	if len(got) != want {
		t.Errorf("%d names for %d programs: some are the same after %d characters", len(got), want, 15)
	}
	if s := got["handle_sys_ente"]; s != [2]string{"handle_sys_enter", "tp_btf/sys_enter"} {
		t.Errorf("sys_enter = %q", s)
	}
}

func programNames(main bool) func() (map[string]bool, error) {
	return func() (map[string]bool, error) {
		load := loadEnforce
		if main {
			load = loadPerch
		}
		spec, err := load()
		if err != nil {
			return nil, err
		}
		out := map[string]bool{}
		for n := range spec.Programs {
			out[n] = true
		}
		return out, nil
	}
}
