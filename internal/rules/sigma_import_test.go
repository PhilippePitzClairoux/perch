package rules

import (
	"os"
	"sort"
	"strings"
	"testing"
)

// TestSigmaRepo imports a SigmaHQ checkout when SIGMA_DIR points at one and
// reports what was skipped and why.
func TestSigmaRepo(t *testing.T) {
	dir := os.Getenv("SIGMA_DIR")
	if dir == "" {
		t.Skip("SIGMA_DIR not set")
	}
	set, err := LoadSigma([]string{dir}, SigmaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]int{}
	for _, s := range set.Skipped {
		r := s.Reason
		if i := strings.Index(r, ": "); i > 0 && strings.HasPrefix(r, "selection") {
			r = r[i+2:]
		}
		reasons[r]++
	}
	var keys []string
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return reasons[keys[i]] > reasons[keys[j]] })
	for _, k := range keys {
		t.Logf("%4d skipped: %s", reasons[k], k)
	}
	t.Logf("imported %d rules, skipped %d; extra syscalls %v; extra paths %d", len(set.Rules), len(set.Skipped), set.Syscalls, len(set.Paths))
	for _, p := range set.Paths {
		t.Logf("  path %q write_only=%v", p.Prefix, p.WriteOnly)
	}
}
