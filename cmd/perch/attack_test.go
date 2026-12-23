package main

import (
	"testing"

	"github.com/perch/perch/internal/behavior"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/mitre"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/rules"
)

// Every technique ATT&CK lists for Linux has a rule, or a reason why not.
func TestCatalogIsDecided(t *testing.T) {
	set, err := rules.Load([]string{"../../rules"})
	if err != nil {
		t.Fatal(err)
	}
	metas := allMetas(detect.NewEngine(proc.NewTable(), detect.Options{}), 1)
	metas = append(metas, behavior.Metas()...)
	for _, r := range intel.Rules(intel.NewManager(intel.Config{})) {
		metas = append(metas, r.Meta())
	}
	for _, r := range set.Rules {
		metas = append(metas, r.Meta())
	}
	var mr []mitre.Rule
	for _, m := range metas {
		mr = append(mr, mitre.Rule{ID: m.ID, Techniques: m.MITRE})
		for _, id := range m.MITRE {
			if mitre.Canonical(id) != id {
				t.Errorf("%s: %s was replaced by %s", m.ID, id, mitre.Canonical(id))
			}
		}
	}
	cov := mitre.Compute(mr)
	for id, by := range cov.Unknown {
		t.Errorf("%v: %s is not a technique for Linux", by, id)
	}
	for _, tech := range mitre.Catalog() {
		covered, reason := len(cov.ByTechnique[tech.ID]) > 0, mitre.Unseen(tech.ID)
		if !covered && reason == "" {
			t.Errorf("%s %s has neither a rule nor a reason in unseen.go", tech.ID, tech.Name)
		}
		if covered && reason != "" {
			t.Errorf("%s %s has a rule (%v): remove it from unseen.go", tech.ID, tech.Name, cov.ByTechnique[tech.ID])
		}
	}
	covered, gaps, unseen := cov.Counts()
	t.Logf("%d covered, %d gaps, %d not visible", covered, gaps, unseen)
}
