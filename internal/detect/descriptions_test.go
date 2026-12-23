package detect

import (
	"testing"

	"github.com/perch/perch/internal/investigate"
)

func TestDescribedRulesHaveSteps(t *testing.T) {
	for id := range descriptions {
		if investigate.ForRule(id) == nil {
			t.Errorf("%s: say in internal/investigate/steps*.txt how to investigate it", id)
		}
	}
}
