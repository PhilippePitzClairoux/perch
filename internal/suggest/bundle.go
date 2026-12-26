package suggest

import (
	"sort"
	"strings"

	"github.com/perch/perch/internal/exclude"
)

// Bundle proposes replacing several path-based exclusions that share a common
// directory with a single prefix exclusion. It is only ever proposed when the
// shared prefix is specific enough to be safe (see safeAnchor / broadDir): the
// consolidation can never widen into a shared directory such as "/",
// "/home/<user>" or "/home/<user>/.local/share".
type Bundle struct {
	Prefix  string   `json:"prefix"`          // the shared directory the members live under
	Pattern string   `json:"pattern"`         // the exe glob the merged exclusion would use
	Rules   []string `json:"rules,omitempty"` // shared rule constraint (empty = all rules)
	Members []string `json:"members"`         // the existing exe patterns it would replace
	Indexes []int    `json:"indexes"`         // indexes (into the input slice) of the exclusions replaced
	Count   int      `json:"count"`           // number of exclusions bundled

	settled []exclude.Suggestion // carried over from the members
}

// Exclusion renders the bundle as the single merged exclusion.
func (b Bundle) Exclusion() exclude.Exclusion {
	return exclude.Exclusion{
		Reason: "bundled " + itoa(b.Count) + " exclusions under " + b.Prefix,
		Rules:  append([]string(nil), b.Rules...),
		Exe:    []string{b.Pattern},

		Suggestions: b.settled,
	}
}

// BundleExclusions scans the exclusion set for groups of path (exe) exclusions
// that share a safe common directory and proposes consolidating each group of
// at least min exclusions into one prefix exclusion. Only "pure path"
// exclusions are considered — those constrained solely by exe (optionally with
// the same rule set); an exclusion that also narrows by comm/cmdline/uid/container is
// left alone, because widening its path could broaden what it suppresses.
func BundleExclusions(items []exclude.Exclusion, min int) []Bundle {
	if min < 2 {
		min = 2
	}
	type group struct {
		rules []string
		paths map[string]bool
		idx   map[int]bool
	}
	groups := map[string]*group{}
	for i, e := range items {
		if len(e.Exe) == 0 || e.Type != exclude.TypeAlert {
			continue
		}
		// Only exe-only (plus rules) exclusions are safe to widen by path.
		if len(e.Comm) > 0 || len(e.Cmdline) > 0 || len(e.UID) > 0 || len(e.Parent) > 0 || len(e.Container) > 0 {
			continue
		}
		rk := ruleKey(e.Rules)
		for _, pat := range e.Exe {
			p, ok := literalPrefix(pat)
			if !ok {
				continue
			}
			anchor, ok := safeAnchor(p)
			if !ok {
				continue // no specific-enough ancestor: never bundle this one
			}
			key := rk + "\x00" + anchor
			g := groups[key]
			if g == nil {
				g = &group{rules: e.Rules, paths: map[string]bool{}, idx: map[int]bool{}}
				groups[key] = g
			}
			g.paths[p] = true
			g.idx[i] = true
		}
	}
	var out []Bundle
	for _, g := range groups {
		if len(g.idx) < min { // "many exclusions share this prefix"
			continue
		}
		paths := sortedKeys(g.paths)
		prefix := commonDir(paths)
		if prefix == "" || broadDir(prefix) { // belt-and-suspenders
			continue
		}
		var settled []exclude.Suggestion
		for _, i := range sortedInts(g.idx) {
			settled = append(settled, items[i].Suggestions...)
		}
		out = append(out, Bundle{
			settled: settled,
			Prefix:  prefix,
			Pattern: prefix + "/*",
			Rules:   g.rules,
			Members: paths,
			Indexes: sortedInts(g.idx),
			Count:   len(g.idx),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Prefix < out[j].Prefix
	})
	return out
}

// ruleKey is the order-independent identity of a rule-matcher set, so only
// exclusions that already apply to the same rules are bundled together.
func ruleKey(rules []string) string {
	if len(rules) == 0 {
		return "" // all rules
	}
	cp := make([]string, len(rules))
	for i, r := range rules {
		cp[i] = strings.ToUpper(strings.TrimSpace(r))
	}
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

// literalPrefix returns the leading literal directory of an exe glob: the text
// before the first '*', trimmed back to a whole path segment so a partial
// segment like "/opt/app*" does not masquerade as the directory "/opt/app".
// It fails for a pattern with no usable absolute prefix.
func literalPrefix(pat string) (string, bool) {
	p := pat
	if i := strings.IndexByte(p, '*'); i >= 0 {
		p = p[:i]
		if !strings.HasSuffix(p, "/") {
			if j := strings.LastIndexByte(p, '/'); j >= 0 {
				p = p[:j+1]
			} else {
				p = ""
			}
		}
	}
	p = strings.TrimRight(p, "/")
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", false
	}
	return p, true
}

// broadDirs are directories a bundle must never widen into: filesystem roots,
// FHS system areas, and the per-user dot-directory roots that many unrelated
// applications share. The "/home/*" segment wildcard matches any single user.
var broadDirs = []string{
	"/",
	"/home", "/home/*", "/root",
	"/home/*/.local", "/home/*/.local/share", "/home/*/.local/bin", "/home/*/.local/state",
	"/home/*/.cache", "/home/*/.config", "/home/*/.var", "/home/*/.var/app",
	"/root/.local", "/root/.local/share", "/root/.local/bin", "/root/.cache", "/root/.config",
	"/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec",
	"/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/share",
	"/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32",
	"/opt", "/etc", "/boot", "/srv", "/mnt", "/media",
	"/var", "/var/lib", "/var/log", "/var/cache", "/var/tmp", "/var/run",
	"/tmp", "/run", "/proc", "/sys", "/dev", "/dev/shm",
}

// broadDir reports whether dir is too permissive to be a bundle target.
func broadDir(dir string) bool {
	dir = strings.TrimRight(dir, "/")
	if dir == "" {
		return true
	}
	for _, p := range broadDirs {
		if segMatch(p, dir) {
			return true
		}
	}
	return false
}

// safeAnchor returns the shallowest ancestor of p (p included) that is not a
// broad directory — i.e. one segment past the deepest broad ancestor. This is
// the grouping key: two paths bundle together only if they share the same
// app-specific root, never merely a shared infrastructure directory. It fails
// when p has no specific-enough ancestor (p is itself at/above a broad dir).
func safeAnchor(p string) (string, bool) {
	p = strings.TrimRight(p, "/")
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	segs := strings.Split(p, "/") // segs[0] == ""
	for i := 2; i <= len(segs); i++ {
		d := strings.Join(segs[:i], "/")
		if !broadDir(d) {
			return d, true
		}
	}
	return "", false
}

// commonDir returns the longest directory prefix common to paths, cut at a
// segment boundary.
func commonDir(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	common := strings.Split(paths[0], "/")
	for _, p := range paths[1:] {
		s := strings.Split(p, "/")
		n := len(common)
		if len(s) < n {
			n = len(s)
		}
		k := 0
		for k < n && common[k] == s[k] {
			k++
		}
		common = common[:k]
	}
	d := strings.TrimRight(strings.Join(common, "/"), "/")
	if d == "" {
		return "/"
	}
	return d
}

// segMatch matches a pattern against a path segment by segment; a "*" segment
// matches any single segment, every other segment must be equal. Both are
// absolute paths with no trailing slash.
func segMatch(pattern, s string) bool {
	if pattern == "/" {
		return s == "" || s == "/"
	}
	ps := strings.Split(pattern, "/")
	ss := strings.Split(s, "/")
	if len(ps) != len(ss) {
		return false
	}
	for i := range ps {
		if ps[i] == "*" {
			continue
		}
		if ps[i] != ss[i] {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedInts(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
