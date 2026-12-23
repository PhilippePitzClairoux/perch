package main

import (
	"strings"
	"testing"

	"github.com/perch/perch/internal/behavior"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/integrity"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/investigate"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/rules"
)

// Whoever looks at an alert should be told what it means.
func TestEveryRuleIsDescribed(t *testing.T) {
	metas := allMetas(detect.NewEngine(proc.NewTable(), detect.Options{}), 1)
	metas = append(metas, behavior.Metas()...)
	metas = append(metas, integrity.MetaIMAFileChanged)
	for _, r := range intel.Rules(intel.NewManager(intel.Config{})) {
		metas = append(metas, r.Meta())
	}
	known := map[string]bool{}
	check := func(id string) {
		known[id] = true
		if investigate.ForRule(id) == nil {
			t.Errorf("%s: say in internal/investigate/steps*.txt how to investigate it", id)
		}
	}
	for _, m := range metas {
		check(m.ID)
		if detect.Describe(m.ID) == "" {
			t.Errorf("%s: add it to internal/detect/descriptions.go", m.ID)
		}
	}
	set, err := rules.Load([]string{"../../rules"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.Rules {
		check(r.Meta().ID)
		if r.Meta().Description == "" {
			t.Errorf("%s: %s has no description", r.File, r.Meta().ID)
		}
	}
	for _, k := range investigate.Keys() {
		if strings.Contains(k, "_") && !known[k] && detect.Describe(k) == "" {
			t.Errorf("there are steps for %s, but no such rule", k)
		}
	}
}
