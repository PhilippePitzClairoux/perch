package main

import (
	"testing"

	"github.com/perch/perch/internal/suggest"
)

func TestExcludeCommandIsQuoted(t *testing.T) {
	got := excludeCommand(suggest.Candidate{Rule: "R", Exe: "/tmp/$(id)'x", Parent: []string{"/usr/bin/make", "a b"}, Container: "nginx:1.27"})
	want := `perch exclude add -rule R -exe '/tmp/$(id)'\''x' -parent '/usr/bin/make,a b' -container nginx:1.27`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
