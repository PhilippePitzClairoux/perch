package exclude

import "testing"

func TestDeleted(t *testing.T) {
	for _, c := range []struct {
		e    Exclusion
		a    Subject
		want bool
	}{
		{Exclusion{Exe: []string{"/opt/x"}}, Subject{Exe: "/opt/x", Deleted: true}, true},
		// Made from alerts of earlier versions.
		{Exclusion{Exe: []string{"/opt/x (deleted)"}}, Subject{Exe: "/opt/x", Deleted: true}, true},
		{Exclusion{Exe: []string{"* (deleted)"}}, Subject{Exe: "/opt/x", Deleted: true}, true},
		{Exclusion{Exe: []string{"/opt/x (deleted)"}}, Subject{Exe: "/opt/x"}, false},
		{Exclusion{Parent: []string{"/opt/x (deleted)"}}, Subject{ParentExe: "/opt/x", ParentDeleted: true}, true},
		{Exclusion{Parent: []string{"/opt/x (deleted)"}}, Subject{ParentExe: "/opt/x"}, false},
	} {
		if got, _ := NewSet([]Exclusion{c.e}).Match(c.a); got != c.want {
			t.Errorf("%+v on %+v: %v", c.e, c.a, got)
		}
	}
}
