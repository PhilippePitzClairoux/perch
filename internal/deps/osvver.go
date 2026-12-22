package deps

import "strings"

// Version comparison for the distro ecosystems OSV ranges use. OSV ECOSYSTEM
// ranges are ordered by the native package-manager semantics, so Debian/Ubuntu
// use dpkg ordering and Alpine uses apk ordering. verCompare returns -1, 0 or 1.

func verCompare(ecosystem, a, b string) int {
	base := ecosystem
	if i := strings.IndexByte(base, ':'); i >= 0 {
		base = base[:i]
	}
	switch base {
	case "Alpine":
		return apkVerCompare(a, b)
	case "npm", "Go", "crates.io", "RubyGems", "Packagist", "Hex", "Pub":
		return semverCompare(a, b)
	case "PyPI":
		return pep440Compare(a, b)
	default: // Debian, Ubuntu and other dpkg-based ecosystems
		return dpkgVerCompare(a, b)
	}
}

// ---- dpkg version comparison (Debian policy §5.6.12) ----

func dpkgVerCompare(a, b string) int {
	ea, ua, ra := splitDebianVersion(a)
	eb, ub, rb := splitDebianVersion(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := dpkgVerPart(ua, ub); c != 0 {
		return c
	}
	return dpkgVerPart(ra, rb)
}

// splitDebianVersion breaks "epoch:upstream-revision" into its three parts.
func splitDebianVersion(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch = atoiSafe(v[:i])
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		revision = v[i+1:]
		upstream = v[:i]
	} else {
		upstream = v
	}
	return epoch, upstream, revision
}

// dpkgVerPart compares two upstream/revision strings per the dpkg algorithm:
// alternate non-digit and digit runs; in non-digit runs '~' sorts before
// everything (even empty) and letters sort before other punctuation.
func dpkgVerPart(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		// Non-digit (lexical) segment.
		ia, ib := 0, 0
		for ia < len(a) && !isDigit(a[ia]) {
			ia++
		}
		for ib < len(b) && !isDigit(b[ib]) {
			ib++
		}
		if c := dpkgLexical(a[:ia], b[:ib]); c != 0 {
			return c
		}
		a, b = a[ia:], b[ib:]
		// Digit segment.
		ja, jb := 0, 0
		for ja < len(a) && isDigit(a[ja]) {
			ja++
		}
		for jb < len(b) && isDigit(b[jb]) {
			jb++
		}
		na := trimZeros(a[:ja])
		nb := trimZeros(b[:jb])
		if len(na) != len(nb) {
			if len(na) < len(nb) {
				return -1
			}
			return 1
		}
		if na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
		a, b = a[ja:], b[jb:]
	}
	return 0
}

// dpkgLexical compares non-digit runs with dpkg's special ordering.
func dpkgLexical(a, b string) int {
	i := 0
	for i < len(a) || i < len(b) {
		var ca, cb int
		if i < len(a) {
			ca = dpkgCharOrder(a[i])
		} else {
			ca = dpkgCharOrder(0)
		}
		if i < len(b) {
			cb = dpkgCharOrder(b[i])
		} else {
			cb = dpkgCharOrder(0)
		}
		if ca != cb {
			if ca < cb {
				return -1
			}
			return 1
		}
		i++
	}
	return 0
}

// dpkgCharOrder ranks a character: '~' lowest (below end-of-string), then
// end-of-string, then letters, then everything else by byte value raised above
// letters so punctuation sorts after.
func dpkgCharOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c == 0:
		return 0
	case isAlpha(c):
		return int(c)
	default:
		return int(c) + 256
	}
}

// ---- apk version comparison (apk-tools) ----
//
// An apk version is dot-separated numeric parts, an optional single letter,
// optional _suffix segments (alpha<beta<pre<rc<(release)<cvs<svn<git<hg<p),
// and an optional -rN build revision. We compare field by field.

func apkVerCompare(a, b string) int {
	na, sa, la, ra := splitApk(a)
	nb, sb, lb, rb := splitApk(b)
	// Numeric dotted parts.
	for i := 0; i < len(na) || i < len(nb); i++ {
		var x, y int
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	// Trailing letter: present sorts after absent.
	if la != lb {
		if la < lb {
			return -1
		}
		return 1
	}
	// Suffix rank (higher rank = newer). A missing suffix is a plain release,
	// which outranks pre-release suffixes but is below post-release ones.
	if c := compareInt(apkSuffixRank(sa), apkSuffixRank(sb)); c != 0 {
		return c
	}
	// Build revision -rN.
	return compareInt(ra, rb)
}

func splitApk(v string) (nums []int, suffix string, letter byte, rev int) {
	rev = -1
	// -rN build revision.
	if i := strings.LastIndex(v, "-r"); i >= 0 && allDigits(v[i+2:]) {
		rev = atoiSafe(v[i+2:])
		v = v[:i]
	}
	// _suffix (take the first; apk allows chains but single is the norm).
	if i := strings.IndexByte(v, '_'); i >= 0 {
		suffix = v[i+1:]
		v = v[:i]
	}
	// optional trailing single letter.
	if n := len(v); n > 0 && isAlpha(v[n-1]) {
		letter = v[n-1]
		v = v[:n-1]
	}
	for _, p := range strings.Split(v, ".") {
		nums = append(nums, atoiSafe(p))
	}
	return nums, suffix, letter, rev
}

// apkSuffixRank ranks a release suffix. Pre-release suffixes are negative so
// they sort below a plain release (rank 0); post-release suffixes are positive.
func apkSuffixRank(s string) int {
	if s == "" {
		return 0
	}
	// strip a trailing numeric component (e.g. "rc1" -> "rc"); apk compares the
	// numeric part separately, but single-suffix packages dominate, so the name
	// rank is the primary signal and ties are rare.
	name := strings.TrimRight(s, "0123456789")
	switch name {
	case "alpha":
		return -5
	case "beta":
		return -4
	case "pre":
		return -3
	case "rc":
		return -2
	case "cvs", "svn", "git", "hg":
		return 1
	case "p":
		return 2
	default:
		return -1 // unknown pre-release-ish suffix sorts just below release
	}
}

// ---- small helpers ----

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func trimZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	return s
}

func atoiSafe(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			break
		}
		n = n*10 + int(s[i]-'0')
	}
	return n
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
