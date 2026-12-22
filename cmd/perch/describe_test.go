package main

import (
	"testing"

	"github.com/perch/perch/internal/behavior"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/integrity"
	"github.com/perch/perch/internal/intel"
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
	for _, m := range metas {
		if detect.Describe(m.ID) == "" {
			t.Errorf("%s: add it to internal/detect/descriptions.go", m.ID)
		}
	}
	set, err := rules.Load([]string{"../../rules"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.Rules {
		if r.Meta().Description == "" {
			t.Errorf("%s: %s has no description", r.File, r.Meta().ID)
		}
	}
}
