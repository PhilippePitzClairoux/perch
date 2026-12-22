package deps

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestDpkgVerCompare(t *testing.T) {
	lt := [][2]string{
		{"1.0", "1.1"},
		{"1.0-1", "1.0-2"},
		{"1.9", "1.10"},
		{"1.0~rc1", "1.0"},
		{"1.0~rc1", "1.0~rc2"},
		{"2.0", "1:0"}, // epoch dominates
		{"1.1.1c-r0", "1.1.1d-r0"},
	}
	for _, c := range lt {
		if got := dpkgVerCompare(c[0], c[1]); got != -1 {
			t.Errorf("dpkg %q vs %q = %d, want -1", c[0], c[1], got)
		}
		if got := dpkgVerCompare(c[1], c[0]); got != 1 {
			t.Errorf("dpkg %q vs %q = %d, want 1", c[1], c[0], got)
		}
	}
	if dpkgVerCompare("1.0-1", "1.0-1") != 0 {
		t.Error("dpkg equal failed")
	}
}

func TestApkVerCompare(t *testing.T) {
	lt := [][2]string{
		{"2.10.6-r0", "2.10.7-r0"},
		{"1.2.3-r0", "1.2.3-r1"},
		{"1.2.9", "1.2.10"},
		{"1.2.3_alpha1", "1.2.3"}, // pre-release < release
		{"1.2.3", "1.2.3_p1"},     // release < post-release
		{"1.2.3_alpha1", "1.2.3_beta1"},
	}
	for _, c := range lt {
		if got := apkVerCompare(c[0], c[1]); got != -1 {
			t.Errorf("apk %q vs %q = %d, want -1", c[0], c[1], got)
		}
		if got := apkVerCompare(c[1], c[0]); got != 1 {
			t.Errorf("apk %q vs %q = %d, want 1", c[1], c[0], got)
		}
	}
	if apkVerCompare("1.2.5-r0", "1.2.5-r0") != 0 {
		t.Error("apk equal failed")
	}
}

func TestCVSSQualitative(t *testing.T) {
	// The real CVE-2021-36159 (apk-tools) vector should rate critical (9.1).
	score, sev, ok := cvssQualitative("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H")
	if !ok || sev != "critical" || score < 9.0 || score > 9.2 {
		t.Fatalf("apk-tools vector: score=%.1f sev=%q ok=%v", score, sev, ok)
	}
	if _, _, ok := cvssQualitative("not a vector"); ok {
		t.Error("garbage vector should not parse")
	}
	if _, sev, _ := cvssQualitative("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"); sev != "low" {
		t.Errorf("expected low, got %q", sev)
	}
}

func TestOSVMatch(t *testing.T) {
	idx := &OSVIndex{Entries: map[string][]OSVEntry{
		osvKey("Alpine:v3.10", "apk-tools"): {{ID: "CVE-2021-36159", Severity: "critical", Ranges: []OSVInterval{{Introduced: "0", Fixed: "2.10.7-r0"}}}},
		osvKey("Debian:13", "openssl"):      {{ID: "CVE-2024-0001", Severity: "high", Ranges: []OSVInterval{{Introduced: "0", Fixed: "3.0.2-1"}}}},
	}}
	// Vulnerable: installed below the fix.
	if got := idx.Match("Alpine:v3.10", "apk-tools", "2.10.6-r0"); len(got) != 1 || got[0].ID != "CVE-2021-36159" {
		t.Fatalf("expected 1 hit, got %+v", got)
	}
	// Patched: installed at the fix.
	if got := idx.Match("Alpine:v3.10", "apk-tools", "2.10.7-r0"); len(got) != 0 {
		t.Fatalf("patched version should not match, got %+v", got)
	}
	// Wrong ecosystem/release: no match.
	if got := idx.Match("Alpine:v3.11", "apk-tools", "2.10.6-r0"); len(got) != 0 {
		t.Fatalf("other release should not match, got %+v", got)
	}
	if got := idx.Match("Debian:13", "openssl", "3.0.1-1"); len(got) != 1 {
		t.Fatalf("debian match failed: %+v", got)
	}
}

func TestIntervalsFromEvents(t *testing.T) {
	// Two disjoint ranges plus a trailing open range.
	ivals := intervalsFromEvents([]osvEvent{
		{Introduced: "0"}, {Fixed: "1.2"},
		{Introduced: "2.0"}, {LastAffected: "2.5"},
		{Introduced: "3.0"},
	})
	want := []OSVInterval{
		{Introduced: "0", Fixed: "1.2"},
		{Introduced: "2.0", LastAffected: "2.5"},
		{Introduced: "3.0"},
	}
	if len(ivals) != len(want) {
		t.Fatalf("got %d intervals, want %d: %+v", len(ivals), len(want), ivals)
	}
	for i := range want {
		if ivals[i] != want[i] {
			t.Errorf("interval %d: got %+v want %+v", i, ivals[i], want[i])
		}
	}
	// Two consecutive introduced: the first closes open-ended.
	two := intervalsFromEvents([]osvEvent{{Introduced: "1.0"}, {Introduced: "2.0"}, {Fixed: "2.1"}})
	if len(two) != 2 || two[0] != (OSVInterval{Introduced: "1.0"}) || two[1] != (OSVInterval{Introduced: "2.0", Fixed: "2.1"}) {
		t.Fatalf("consecutive introduced: %+v", two)
	}
}

func TestMatchIntervalSemantics(t *testing.T) {
	idx := &OSVIndex{Entries: map[string][]OSVEntry{
		// A multi-interval advisory: vulnerable in [0,1.2) and [2.0,2.5].
		osvKey("Debian:13", "multi"): {{ID: "CVE-M", Severity: "high", Ranges: []OSVInterval{
			{Introduced: "0", Fixed: "1.2"},
			{Introduced: "2.0", LastAffected: "2.5"},
		}}},
		// An open-ended advisory (no fix available): everything >= 1.0 affected.
		osvKey("Debian:13", "nofix"): {{ID: "CVE-N", Severity: "medium", Ranges: []OSVInterval{{Introduced: "1.0"}}}},
	}}
	cases := []struct {
		pkg, ver string
		want     bool
		fixed    string
	}{
		{"multi", "1.1", true, "1.2"},  // in first interval
		{"multi", "1.2", false, ""},    // exactly the fix: safe
		{"multi", "1.5", false, ""},    // between intervals: safe
		{"multi", "2.3", true, ""},     // in the last_affected interval, no fix surfaced
		{"multi", "2.6", false, ""},    // past last_affected: safe
		{"nofix", "0.9", false, ""},    // below introduced
		{"nofix", "9.9", true, ""},     // open-ended: still affected
	}
	for _, c := range cases {
		got := idx.Match("Debian:13", c.pkg, c.ver)
		if (len(got) == 1) != c.want {
			t.Errorf("%s %s: matched=%v want %v (%+v)", c.pkg, c.ver, len(got) == 1, c.want, got)
			continue
		}
		if c.want && got[0].Fixed != c.fixed {
			t.Errorf("%s %s: fixed=%q want %q", c.pkg, c.ver, got[0].Fixed, c.fixed)
		}
	}
}

func TestFoldDocIndexesSemverRanges(t *testing.T) {
	// npm/PyPI/Go advisories use SEMVER ranges; they must be indexed (the bug
	// this guards against silently dropped every one of them).
	doc := osvDoc{
		ID: "GHSA-xxxx",
		Affected: []osvAffected{{
			Package: struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			}{Ecosystem: "npm", Name: "lodash"},
			Ranges: []osvRange{{Type: "SEMVER", Events: []osvEvent{{Introduced: "0"}, {Fixed: "4.17.21"}}}},
		}},
	}
	idx := &OSVIndex{Entries: map[string][]OSVEntry{}}
	foldDoc(&doc, idx)
	if got := idx.Match("npm", "lodash", "4.17.20"); len(got) != 1 {
		t.Fatalf("SEMVER range not indexed/matched: %+v", got)
	}
	if got := idx.Match("npm", "lodash", "4.17.21"); len(got) != 0 {
		t.Fatalf("fixed npm version should not match: %+v", got)
	}
}

// makeOSVZip builds an in-memory OSV all.zip with the given advisory JSONs.
func makeOSVZip(t *testing.T, docs ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, d := range docs {
		w, err := zw.Create("adv-" + string(rune('a'+i)) + ".json")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(w, strings.NewReader(d))
	}
	zw.Close()
	return buf.Bytes()
}

func TestSyncOSVAndMatch(t *testing.T) {
	alpineDoc := `{
	  "id":"ALPINE-CVE-2021-36159","upstream":["CVE-2021-36159"],
	  "summary":"libfetch out-of-bounds read",
	  "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H"}],
	  "affected":[{"package":{"ecosystem":"Alpine:v3.10","name":"apk-tools"},
	    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.10.7-r0"}]}]}]
	}`
	zipBytes := makeOSVZip(t, alpineDoc)
	get := func(ctx context.Context, url string) (io.ReadCloser, error) {
		if !strings.Contains(url, "/Alpine/") {
			// Return an empty zip for other ecosystems.
			return io.NopCloser(bytes.NewReader(makeOSVZip(t))), nil
		}
		return io.NopCloser(bytes.NewReader(zipBytes)), nil
	}
	dir := t.TempDir()
	idx, err := SyncOSV(context.Background(), dir, []string{"Alpine"}, get)
	if err != nil {
		t.Fatal(err)
	}
	if idx.Count != 1 {
		t.Fatalf("expected 1 advisory, got %d", idx.Count)
	}
	// Severity should be derived from the CVSS vector.
	hits := idx.Match("Alpine:v3.10", "apk-tools", "2.10.6-r0")
	if len(hits) != 1 || hits[0].Severity != "critical" || hits[0].ID != "CVE-2021-36159" {
		t.Fatalf("match after sync: %+v", hits)
	}
	// Reload from disk and re-match.
	loaded, err := LoadOSV(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Match("Alpine:v3.10", "apk-tools", "2.10.6-r0"); len(got) != 1 {
		t.Fatalf("reloaded index lost data: %+v", got)
	}
	// Provenance recorded for the ecosystem.
	if src, ok := idx.Sources["Alpine"]; !ok || src.Count != 1 || src.Bytes == 0 || len(src.SHA256) != 64 {
		t.Fatalf("missing/incomplete OSV source provenance: %+v", idx.Sources)
	}
}

// E3: a sync whose advisory count collapses versus the last good index is
// refused (the signature of a poisoned/truncated download), unless forced.
func TestSyncOSVRegressionGuard(t *testing.T) {
	// Build a "healthy" ecosystem with many advisories.
	var bigDocs []string
	for i := 0; i < 100; i++ {
		bigDocs = append(bigDocs, fmt.Sprintf(`{"id":"CVE-2020-%04d","affected":[{"package":{"ecosystem":"Debian:13","name":"pkg%d"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"}]}]}]}`, i, i))
	}
	full := makeOSVZip(t, bigDocs...)
	empty := makeOSVZip(t) // attacker serves an (almost) empty db

	serve := &swapGetter{data: full}
	get := func(ctx context.Context, url string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(serve.data)), nil
	}
	dir := t.TempDir()

	// First sync: establishes the healthy baseline.
	idx, err := SyncOSV(context.Background(), dir, []string{"Debian"}, get)
	if err != nil {
		t.Fatal(err)
	}
	if idx.Count != 100 {
		t.Fatalf("baseline count = %d, want 100", idx.Count)
	}

	// Attacker now serves an empty zip: the guard must refuse and keep the old index.
	serve.data = empty
	_, err = SyncOSV(context.Background(), dir, []string{"Debian"}, get)
	var re *OSVRegressionError
	if !errors.As(err, &re) {
		t.Fatalf("expected OSVRegressionError, got %v", err)
	}
	if kept, _ := LoadOSV(dir); kept == nil || kept.Count != 100 {
		t.Fatalf("regression guard must preserve the previous index, got %+v", kept)
	}

	// With ForceSync the collapse is accepted.
	if _, err := SyncOSV(context.Background(), dir, []string{"Debian"}, get, ForceSync()); err != nil {
		t.Fatalf("forced sync should succeed: %v", err)
	}
	if forced, _ := LoadOSV(dir); forced.Count != 0 {
		t.Fatalf("forced sync should have overwritten, count = %d", forced.Count)
	}
}

type swapGetter struct{ data []byte }

func TestEcosystemFromOSRelease(t *testing.T) {
	cases := map[string]string{
		"ID=alpine\nVERSION_ID=3.10.9\n":       "Alpine:v3.10",
		"ID=debian\nVERSION_ID=\"13\"\n":       "Debian:13",
		"ID=debian\nVERSION_CODENAME=trixie\n": "Debian:13",
		"ID=ubuntu\nVERSION_ID=\"22.04\"\n":    "Ubuntu:22.04",
		"ID=fedora\nVERSION_ID=40\n":           "",
	}
	for in, want := range cases {
		if got := ecosystemFromOSRelease([]byte(in)); got != want {
			t.Errorf("os-release %q -> %q, want %q", in, got, want)
		}
	}
}
