package clamav

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// allNames returns every signature that matches, for comparing with clamscan.
func allNames(db *DB, data []byte) []string {
	seen := map[string]bool{}
	for {
		n, ok, err := db.MatchContent(data)
		if err != nil {
			panic(err)
		}
		if !ok {
			break
		}
		seen[n] = true
		for i := range db.pats.users { // take it out and look again
			u := &db.pats.users[i]
			u.body = slices.DeleteFunc(u.body, func(b body) bool { return db.names.get(b.name) == n })
		}
		for _, l := range db.pats.logic {
			if db.names.get(l.name) == n {
				l.size = &[2]int{1, 0}
			}
		}
	}
	var out []string
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

type gen struct {
	*rand.Rand
	files [][]byte
	elf   []bool
}

// piece makes a pattern from bytes of a file, with some of it changed to
// wildcards.
func (g *gen) piece(b []byte, wild bool) string {
	var o strings.Builder
	for i := 0; i < len(b); i++ {
		h := hex.EncodeToString(b[i : i+1])
		r := 99
		if wild && i > 2 && i < len(b)-1 {
			r = g.Intn(60)
		}
		switch r {
		case 0:
			o.WriteString("??")
		case 1:
			o.WriteString(h[:1] + "?")
		case 2:
			o.WriteString("?" + h[1:])
		case 3:
			fmt.Fprintf(&o, "(%s|%02x)", h, g.Intn(256))
		case 4:
			fmt.Fprintf(&o, "!(%02x|%02x)", g.Intn(256), g.Intn(256))
		case 5:
			fmt.Fprintf(&o, "(%02x%02x|%s)", g.Intn(256), g.Intn(256), h)
		default:
			o.WriteString(h)
		}
	}
	return o.String()
}

// place picks a spot without long runs of one byte. On those, the number of
// matches is beyond what ClamAV keeps track of.
func (g *gen) place(f []byte) int {
	for {
		at := g.Intn(len(f) - 400)
		if bytes.Count(f[at:at+150], f[at:at+1]) < 50 && bytes.Count(f[at:at+150], []byte{0}) < 50 {
			return at
		}
	}
}

func (g *gen) pattern(f []byte) (string, int) {
	n := 1 + g.Intn(3)
	at := g.place(f)
	start := at
	s := ""
	for i := range n {
		l := 5 + g.Intn(14)
		if i > 0 {
			skip := 1 + g.Intn(40)
			d := 0
			if g.Intn(5) == 0 {
				d = 3 // just out of reach, or not
			}
			switch g.Intn(5) {
			case 0:
				s += "*"
			case 1:
				s += fmt.Sprintf("{%d}", skip+d)
			case 2:
				s += fmt.Sprintf("{%d-%d}", max(0, skip-g.Intn(5)+d), skip+d+g.Intn(5))
			case 3:
				s += fmt.Sprintf("{-%d}", max(1, skip-d))
			default:
				s += fmt.Sprintf("{%d-}", max(0, skip-g.Intn(4)+2*d))
			}
			at += skip
		}
		s += g.piece(f[at:at+l], true)
		at += l
	}
	return s, start
}

func (g *gen) offset(f []byte, start int, isELF bool) string {
	d := g.Intn(3) - 1
	switch g.Intn(8) {
	case 0:
		return fmt.Sprint(max(0, start+d))
	case 1:
		return fmt.Sprintf("%d,%d", max(0, start-g.Intn(8)), g.Intn(8))
	case 2:
		return fmt.Sprintf("EOF-%d,%d", len(f)-start+g.Intn(4), g.Intn(5))
	case 3:
		if x := parseELF(f); isELF && x != nil && start >= x.entry {
			return fmt.Sprintf("EP+%d,%d", max(0, start-x.entry-g.Intn(3)), g.Intn(4))
		}
	case 4:
		if x := parseELF(f); isELF && x != nil && len(x.sections) > 0 {
			i := g.Intn(len(x.sections))
			if start >= x.sections[i].start {
				if g.Intn(2) == 0 {
					return fmt.Sprintf("SE%d", i)
				}
				return fmt.Sprintf("S%d+%d,%d", i, start-x.sections[i].start, g.Intn(3))
			}
		}
	}
	return "*"
}

// TestAgainstClamscan compares perch with ClamAV on random signatures. It
// needs clamscan, and does not run without it.
func TestAgainstClamscan(t *testing.T) {
	bin, err := exec.LookPath("clamscan")
	if err != nil {
		t.Skip("clamscan is not installed")
	}
	seed := int64(1)
	fmt.Sscan(os.Getenv("SEED"), &seed)
	g := &gen{Rand: rand.New(rand.NewSource(seed))}
	dir := t.TempDir()
	sigs := filepath.Join(dir, "sigs")
	in := filepath.Join(dir, "in")
	os.Mkdir(sigs, 0o755)
	os.Mkdir(in, 0o755)
	var paths []string
	add := func(name string, b []byte, elf bool) {
		p := filepath.Join(in, name)
		os.WriteFile(p, b, 0o644)
		paths = append(paths, p)
		g.files, g.elf = append(g.files, b), append(g.elf, elf)
	}
	for _, p := range []string{"/bin/true", "/bin/ls", "/bin/cat", "/usr/bin/id"} {
		if b, err := os.ReadFile(p); err == nil && len(b) > 4096 && len(b) < 4<<20 {
			add(filepath.Base(p), b, true)
		}
	}
	for i := range 3 {
		b := make([]byte, 30000)
		g.Read(b)
		copy(b, "\x01\x02\x03\x04")
		add(fmt.Sprint("data", i), b, false)
	}
	var text bytes.Buffer
	text.WriteString("#!/bin/sh\n")
	for i := range 1500 {
		fmt.Fprintf(&text, "Echo \t %d  Value_%x\r\nif [ -f /tmp/%d ];  then\n", i, g.Uint32(), g.Intn(1000))
	}
	add("script.sh", text.Bytes(), false)

	var ndb, ldb strings.Builder
	source := func() (i int, f []byte, target int) {
		i = g.Intn(len(g.files))
		f = g.files[i]
		if g.elf[i] && g.Intn(2) == 0 {
			target = targetELF
		}
		if i == len(g.files)-1 {
			if g.Intn(3) > 0 {
				target = targetText
			}
			if g.Intn(2) == 0 {
				f = normalize(nil, f)
			}
		}
		return
	}
	for n := range 600 {
		i, f, target := source()
		s, start := g.pattern(f)
		off := "*"
		if i < len(g.files)-1 && (target == targetELF || !g.elf[i]) {
			off = g.offset(f, start, target == targetELF)
		}
		fmt.Fprintf(&ndb, "Body.%d:%d:%s:%s\n", n, target, off, s)
	}
	for n := range 600 {
		i, f, target := source()
		parts := make([]string, 1+g.Intn(4))
		ids := make([]string, len(parts))
		for j := range parts {
			at := g.place(f)
			b := f[at : at+2+g.Intn(10)]
			if g.Intn(3) == 0 {
				b = f[at : at+5]
			}
			if g.Intn(5) == 0 {
				parts[j] = "ffee01dd02cc" // nowhere
			} else if g.Intn(3) == 0 {
				parts[j], _ = g.pattern(f)
			} else {
				parts[j] = g.piece(append(b[:0:0], b...), len(b) > 6)
				if len(b) < 4 {
					parts[j] = g.piece(f[at:at+4], false)
				}
			}
			switch g.Intn(8) {
			case 0:
				parts[j] += "::i"
			case 1:
				parts[j] += "::f"
			case 2:
				parts[j] += "::wa"
			case 3:
				parts[j] = "(" + string("BLW"[g.Intn(3)]) + ")" + parts[j]
			case 4:
				parts[j] += "(" + string("BLW"[g.Intn(3)]) + ")"
			case 5:
				if j > 0 {
					at := g.place(f)
					r := ""
					for _, c := range f[at : at+4] {
						r += fmt.Sprintf(`\x%02x`, c)
					}
					parts[j] = fmt.Sprintf("0/%s.{0,3}/%s", r, []string{"", "g", "s", "sg"}[g.Intn(4)])
				}
			case 6:
				if j > 0 && !strings.Contains(parts[0], "/") {
					parts[j] = fmt.Sprintf("0(>>%d#i%s%d#%s%d)", g.Intn(20), []string{"l", "b"}[g.Intn(2)], []int{1, 2, 4}[g.Intn(3)],
						[]string{">", "<", "="}[g.Intn(3)], g.Intn(200))
				}
			}
			ids[j] = fmt.Sprint(j)
			if g.Intn(3) == 0 {
				ids[j] += string("=<>"[g.Intn(3)]) + fmt.Sprint(g.Intn(4))
			}
		}
		e := ids[0]
		for j := 1; j < len(ids); j++ {
			e += string("&|"[g.Intn(2)]) + ids[j]
			if g.Intn(3) == 0 {
				e = "(" + e + ")"
				if g.Intn(2) == 0 {
					e += string("=<>"[g.Intn(3)]) + fmt.Sprint(g.Intn(6))
					if g.Intn(2) == 0 {
						e += "," + fmt.Sprint(1+g.Intn(2))
					}
				}
			}
		}
		cond := ""
		if i < len(g.files)-1 && g.Intn(6) == 0 {
			cond = fmt.Sprintf(",FileSize:%d-%d", len(f)-g.Intn(1000), len(f)+g.Intn(1000))
		}
		fmt.Fprintf(&ldb, "Logical.%d;Engine:81-255,Target:%d%s;%s;%s\n", n, target, cond, e, strings.Join(parts, ";"))
	}
	files := map[string][]string{"t.ndb": strings.Split(ndb.String(), "\n"), "t.ldb": strings.Split(ldb.String(), "\n")}
	args := append([]string{"--allmatch", "--no-summary", "-d", sigs}, paths...)
	var out []byte
	for dropped := 0; ; dropped++ {
		for n, l := range files {
			os.WriteFile(filepath.Join(sigs, n), []byte(strings.Join(l, "\n")), 0o644)
		}
		var err error
		out, err = exec.Command(bin, args...).CombinedOutput()
		x, ok := err.(*exec.ExitError)
		if err == nil || ok && x.ExitCode() == 1 {
			t.Logf("clamscan refused %d of the signatures", dropped)
			break
		}
		// Leave out what clamscan does not accept.
		m := regexp.MustCompile(`at line (\d+)\n(?:.*\n)*?.*/(t\.[nl]db)`).FindSubmatch(out)
		if m == nil || dropped > 400 {
			t.Fatalf("clamscan: %v\n%.3000s", err, out)
		}
		n, _ := strconv.Atoi(string(m[1]))
		l := files[string(m[2])]
		files[string(m[2])] = append(l[:n-1:n-1], l[n:]...)
	}
	theirs := map[string]map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		p, rest, ok := strings.Cut(l, ": ")
		if name, bad := strings.CutSuffix(rest, ".UNOFFICIAL FOUND"); ok && bad {
			if theirs[p] == nil {
				theirs[p] = map[string]bool{}
			}
			theirs[p][name] = true
		}
	}
	lines := map[string]string{}
	for _, l := range strings.Split(ndb.String()+ldb.String(), "\n") {
		if i := strings.IndexAny(l, ":;"); i > 0 {
			lines[l[:i]] = l
		}
	}
	both, unsure := 0, 0
	for i, p := range paths {
		db, err := Load(sigs)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			t.Logf("%+v", db.Stats())
		}
		loaded := map[string]bool{}
		for _, u := range db.pats.users {
			for _, b := range u.body {
				loaded[db.names.get(b.name)] = true
			}
		}
		for _, l := range db.pats.logic {
			loaded[db.names.get(l.name)] = true
		}
		ours := map[string]bool{}
		for _, n := range allNames(db, g.files[i]) {
			ours[n] = true
			if theirs[p][n] {
				both++
			} else {
				unsure++
				if unsure < 25 {
					t.Logf("%s: only perch: %.400s", filepath.Base(p), lines[n])
				}
			}
		}
		for n := range theirs[p] {
			if !ours[n] && loaded[n] { // not those perch refuses on purpose
				unsure++
				if unsure < 25 {
					t.Logf("%s: only clamscan: %.400s", filepath.Base(p), lines[n])
				}
			}
		}
	}
	t.Logf("%d matches of both, %d of one only", both, unsure)
	// ClamAV itself misses a few: it follows only some places at a time, and
	// reads large files in pieces.
	if both < 300 || unsure*200 > both {
		t.Error("perch and clamscan disagree")
	}
}
