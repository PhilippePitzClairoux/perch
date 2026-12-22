package deps

import (
	"strconv"
	"strings"
)

// Version comparison for the language ecosystems (npm, Go, PyPI) whose OSV
// ranges are not ordered by distro package-manager semantics. semverCompare
// covers npm and Go (both strict SemVer; Go tags carry a leading 'v'); PyPI
// uses PEP 440. Each returns -1, 0 or 1.

// semverCompare compares two SemVer strings. Build metadata (after '+') is
// ignored; a prerelease (after '-') sorts below the corresponding release.
func semverCompare(a, b string) int {
	a = strings.TrimPrefix(strings.TrimSpace(a), "v")
	b = strings.TrimPrefix(strings.TrimSpace(b), "v")
	a = stripBuild(a)
	b = stripBuild(b)

	ra, pa := splitPre(a)
	rb, pb := splitPre(b)
	if c := compareDotNums(ra, rb); c != 0 {
		return c
	}
	// Equal release: no prerelease outranks a prerelease.
	switch {
	case pa == "" && pb == "":
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	return comparePrerelease(pa, pb)
}

func stripBuild(v string) string {
	if i := strings.IndexByte(v, '+'); i >= 0 {
		return v[:i]
	}
	return v
}

func splitPre(v string) (release, pre string) {
	if i := strings.IndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

// compareDotNums compares dot-separated numeric release parts, padding the
// shorter with zeros.
func compareDotNums(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(numPrefix(pa[i]))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(numPrefix(pb[i]))
		}
		if x != y {
			return compareInt(x, y)
		}
	}
	return 0
}

// comparePrerelease compares SemVer prerelease strings per spec §11: numeric
// identifiers compare numerically, alphanumeric lexically, numeric < alphanumeric,
// and a larger set of fields outranks a smaller when all preceding are equal.
func comparePrerelease(a, b string) int {
	ida := strings.Split(a, ".")
	idb := strings.Split(b, ".")
	for i := 0; i < len(ida) && i < len(idb); i++ {
		x, y := ida[i], idb[i]
		xn, xIsNum := toInt(x)
		yn, yIsNum := toInt(y)
		switch {
		case xIsNum && yIsNum:
			if xn != yn {
				return compareInt(xn, yn)
			}
		case xIsNum && !yIsNum:
			return -1 // numeric < alphanumeric
		case !xIsNum && yIsNum:
			return 1
		default:
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		}
	}
	return compareInt(len(ida), len(idb))
}

func toInt(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil
}

func numPrefix(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// --- PEP 440 (PyPI) ---------------------------------------------------------
//
// A bounded implementation covering the forms seen in practice:
//   [N!]N(.N)*[{a|b|rc}N][.postN][.devN]
// Ordering: dev < pre < (no pre/post/dev) < post, within equal epoch+release.

type pep440 struct {
	epoch   int
	release []int
	preRank int // -1 none; else a/b/rc rank
	preNum  int
	post    int // -1 none
	dev     int // -1 none
}

func pep440Compare(a, b string) int {
	pa := parsePEP440(a)
	pb := parsePEP440(b)
	if pa.epoch != pb.epoch {
		return compareInt(pa.epoch, pb.epoch)
	}
	for i := 0; i < len(pa.release) || i < len(pb.release); i++ {
		var x, y int
		if i < len(pa.release) {
			x = pa.release[i]
		}
		if i < len(pb.release) {
			y = pb.release[i]
		}
		if x != y {
			return compareInt(x, y)
		}
	}
	// Pre-release stage. "release phase" rank: dev(0) < pre(1) < final(2) < post(3).
	if c := compareInt(pep440Phase(pa), pep440Phase(pb)); c != 0 {
		return c
	}
	if pa.preRank != pb.preRank {
		return compareInt(pa.preRank, pb.preRank)
	}
	if pa.preNum != pb.preNum {
		return compareInt(pa.preNum, pb.preNum)
	}
	if pa.post != pb.post {
		return compareInt(pa.post, pb.post)
	}
	return compareInt(pa.dev, pb.dev)
}

// pep440Phase ranks the overall phase so dev<pre<final<post sort correctly even
// when the finer fields are absent (-1).
func pep440Phase(p pep440) int {
	switch {
	case p.dev >= 0 && p.preRank < 0 && p.post < 0:
		return 0 // pure .devN
	case p.preRank >= 0:
		return 1 // pre-release (possibly with .dev/.post appended)
	case p.post >= 0:
		return 3 // post-release
	default:
		return 2 // final
	}
}

func parsePEP440(v string) pep440 {
	p := pep440{preRank: -1, post: -1, dev: -1}
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '!'); i >= 0 {
		p.epoch, _ = strconv.Atoi(v[:i])
		v = v[i+1:]
	}
	// Strip the optional .devN and .postN suffixes first (they trail any
	// pre-release tag), then the remainder is release + optional pre-release.
	if i := strings.Index(v, ".dev"); i >= 0 {
		p.dev, _ = strconv.Atoi(numPrefix(v[i+4:]))
		v = v[:i]
	}
	if i := strings.Index(v, ".post"); i >= 0 {
		p.post, _ = strconv.Atoi(numPrefix(v[i+5:]))
		v = v[:i]
	}
	p.release, v = splitPEP440Release(v)
	parsePEP440Pre(&p, v)
	return p
}

// splitPEP440Release reads the leading dotted numeric release and returns the
// remainder (the pre-release tag, if any).
func splitPEP440Release(v string) ([]int, string) {
	var rel []int
	i := 0
	for i < len(v) {
		if v[i] >= '0' && v[i] <= '9' {
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			n, _ := strconv.Atoi(v[i:j])
			rel = append(rel, n)
			i = j
			if i < len(v) && v[i] == '.' {
				i++
				continue
			}
			break
		}
		break
	}
	return rel, v[i:]
}

func parsePEP440Pre(p *pep440, rest string) {
	rest = strings.TrimPrefix(rest, ".")
	switch {
	case strings.HasPrefix(rest, "rc"):
		p.preRank, p.preNum = 2, atoiSafe(rest[2:])
	case strings.HasPrefix(rest, "alpha"):
		p.preRank, p.preNum = 0, atoiSafe(rest[5:])
	case strings.HasPrefix(rest, "beta"):
		p.preRank, p.preNum = 1, atoiSafe(rest[4:])
	case strings.HasPrefix(rest, "a"):
		p.preRank, p.preNum = 0, atoiSafe(rest[1:])
	case strings.HasPrefix(rest, "b"):
		p.preRank, p.preNum = 1, atoiSafe(rest[1:])
	}
}
