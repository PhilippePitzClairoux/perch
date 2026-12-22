package suggest

import (
	"reflect"
	"testing"

	"github.com/perch/perch/internal/exclude"
)

func exe(paths ...string) exclude.Exclusion { return exclude.Exclusion{Exe: paths} }

func findBundle(bs []Bundle, prefix string) (Bundle, bool) {
	for _, b := range bs {
		if b.Prefix == prefix {
			return b, true
		}
	}
	return Bundle{}, false
}

func TestBundleSteam(t *testing.T) {
	// Several Steam game exclusions under one app directory → one prefix.
	items := []exclude.Exclusion{
		exe("/home/x/.local/share/Steam/steamapps/common/GameA/game.sh"),
		exe("/home/x/.local/share/Steam/steamapps/common/GameB/run"),
		exe("/home/x/.local/share/Steam/steamapps/common/GameC/launch"),
	}
	bs := BundleExclusions(items, 2)
	b, ok := findBundle(bs, "/home/x/.local/share/Steam/steamapps/common")
	if !ok {
		t.Fatalf("expected a steamapps/common bundle, got %+v", bs)
	}
	if b.Count != 3 || b.Pattern != "/home/x/.local/share/Steam/steamapps/common/*" {
		t.Fatalf("bundle = %+v", b)
	}
	if !reflect.DeepEqual(b.Indexes, []int{0, 1, 2}) {
		t.Fatalf("indexes = %v", b.Indexes)
	}
}

func TestBundleStopsAtAppRoot(t *testing.T) {
	// Entries spread across Steam subdirs bundle at the Steam app root, never
	// at the shared .local/share.
	items := []exclude.Exclusion{
		exe("/home/x/.local/share/Steam/steamapps/common/G/run"),
		exe("/home/x/.local/share/Steam/config/config.vdf"),
		exe("/home/x/.local/share/Steam/ubuntu12_64/steam"),
	}
	bs := BundleExclusions(items, 2)
	if _, ok := findBundle(bs, "/home/x/.local/share/Steam"); !ok {
		t.Fatalf("expected a Steam app-root bundle, got %+v", bs)
	}
	for _, b := range bs {
		if broadDir(b.Prefix) {
			t.Fatalf("bundle prefix is too broad: %q", b.Prefix)
		}
	}
}

func TestBundleNeverMergesDifferentApps(t *testing.T) {
	// Two different apps under .local/share must NOT merge into .local/share.
	items := []exclude.Exclusion{
		exe("/home/x/.local/share/Steam/a"),
		exe("/home/x/.local/share/vlc/b"),
	}
	bs := BundleExclusions(items, 2)
	for _, b := range bs {
		if b.Prefix == "/home/x/.local/share" || broadDir(b.Prefix) {
			t.Fatalf("unsafe bundle produced: %+v", bs)
		}
	}
	// With only one path per app and min 2, there should be nothing to bundle.
	if len(bs) != 0 {
		t.Fatalf("expected no bundles, got %+v", bs)
	}
}

func TestBundleRespectsMin(t *testing.T) {
	items := []exclude.Exclusion{
		exe("/opt/vendor/app1/bin/x"),
		exe("/opt/vendor/app2/bin/y"),
	}
	if bs := BundleExclusions(items, 3); len(bs) != 0 {
		t.Fatalf("min=3 should suppress a 2-member bundle, got %+v", bs)
	}
	bs := BundleExclusions(items, 2)
	if b, ok := findBundle(bs, "/opt/vendor"); !ok || b.Count != 2 {
		t.Fatalf("expected /opt/vendor bundle, got %+v", bs)
	}
}

func TestBundleSafetyGuards(t *testing.T) {
	// None of these should ever yield a bundle: they share only a broad dir.
	cases := [][]exclude.Exclusion{
		{exe("/a"), exe("/b")},                                         // would be "/"
		{exe("/home/x/.local/a"), exe("/home/x/.local/b")},             // .local root is broad
		{exe("/home/x/.local/share/a"), exe("/home/x/.local/share/b")}, // .local/share is broad
		{exe("/usr/bin/a"), exe("/usr/bin/b")},                         // /usr/bin is broad
		{exe("/home/x/a"), exe("/home/x/b")},                           // /home/x is broad
	}
	for i, items := range cases {
		bs := BundleExclusions(items, 2)
		for _, b := range bs {
			if broadDir(b.Prefix) {
				t.Fatalf("case %d produced broad bundle %q", i, b.Prefix)
			}
		}
	}
}

func TestBundleIgnoresConstrainedExclusions(t *testing.T) {
	// An exclusion also narrowed by comm must not be bundled by path.
	items := []exclude.Exclusion{
		{Exe: []string{"/home/x/.local/share/Steam/a"}, Comm: []string{"steam"}},
		{Exe: []string{"/home/x/.local/share/Steam/b"}, Comm: []string{"steam"}},
	}
	if bs := BundleExclusions(items, 2); len(bs) != 0 {
		t.Fatalf("comm-constrained exclusions should be left alone, got %+v", bs)
	}
}

func TestBundleSeparatesRuleSets(t *testing.T) {
	// Same directory, different rule constraints → not merged across rules.
	items := []exclude.Exclusion{
		{Exe: []string{"/opt/vendor/app1/x"}, Rules: []string{"EXEC_FROM_TMP"}},
		{Exe: []string{"/opt/vendor/app2/y"}, Rules: []string{"UNUSUAL_CHILD_PROCESS"}},
	}
	if bs := BundleExclusions(items, 2); len(bs) != 0 {
		t.Fatalf("different rule sets must not merge, got %+v", bs)
	}
	// Same rule set does merge.
	items = []exclude.Exclusion{
		{Exe: []string{"/opt/vendor/app1/x"}, Rules: []string{"EXEC_FROM_TMP"}},
		{Exe: []string{"/opt/vendor/app2/y"}, Rules: []string{"EXEC_FROM_TMP"}},
	}
	bs := BundleExclusions(items, 2)
	if b, ok := findBundle(bs, "/opt/vendor"); !ok || !reflect.DeepEqual(b.Rules, []string{"EXEC_FROM_TMP"}) {
		t.Fatalf("expected a rule-scoped /opt/vendor bundle, got %+v", bs)
	}
}

func TestSafeAnchor(t *testing.T) {
	cases := map[string]string{
		"/home/x/.local/share/Steam/steamapps/common/G/run": "/home/x/.local/share/Steam",
		"/opt/vendor/app/bin/x":                             "/opt/vendor",
		"/usr/local/myapp/bin":                              "/usr/local/myapp",
	}
	for in, want := range cases {
		got, ok := safeAnchor(in)
		if !ok || got != want {
			t.Errorf("safeAnchor(%q) = %q,%v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"/home/x/.local/share", "/home/x", "/usr/bin", "/", "relative/x"} {
		if got, ok := safeAnchor(in); ok {
			t.Errorf("safeAnchor(%q) = %q; want no safe anchor", in, got)
		}
	}
}

func TestBundleKeepsParents(t *testing.T) {
	var items []exclude.Exclusion
	for _, p := range []string{"/opt/app/a", "/opt/app/b", "/opt/app/c"} {
		items = append(items, exclude.Exclusion{Exe: []string{p}, Parent: []string{"make"}})
	}
	if b := BundleExclusions(items, 3); len(b) != 0 {
		t.Errorf("would drop the parent: %+v", b)
	}
}
