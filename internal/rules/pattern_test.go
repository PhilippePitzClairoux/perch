package rules

import (
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestNeedles(t *testing.T) {
	for expr, want := range map[string][]string{
		`^(cat|less)$`:         {"cat", "less"},
		`\bscan\b`:             {"scan"},
		`a.*secret[0-9]+x`:     {"secret"},
		`(?i)Token`:            {"token"},
		`(foo)?bar`:            {"bar"},
		`(foo){2,}`:            {"foo"},
		`foo|[0-9]+`:           nil,
		`(foo)*`:               nil,
		`[a-z]+`:               nil,
		``:                     nil,
		`(?i)straße`:           nil,
		`Abc|(?i:def)`:         {"abc", "def"},
		`^(firefox.*|chrome)$`: {"firefox", "chrome"},
	} {
		p, err := compilePattern(expr)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.needles, want) {
			t.Errorf("%q needs %q, want %q", expr, p.needles, want)
		}
	}
	p, _ := compilePattern(`(?i)\bkeys\b`)
	for _, s := range []string{"keys", "KEYS", "\u212aeys", "key\u017f"} {
		if p.MatchString(s) != p.re.MatchString(s) {
			t.Errorf("%q: %v", s, p.MatchString(s))
		}
	}
}

// The shortcut never changes a result, for any shipped expression.
func TestPatternAgrees(t *testing.T) {
	set, err := Load([]string{"../../rules"})
	if err != nil {
		t.Fatal(err)
	}
	var all []*pattern
	for _, r := range set.Rules {
		for _, sel := range r.selections {
			for _, g := range sel {
				for _, m := range g {
					for _, v := range m.values {
						for _, p := range []*pattern{v.re, v.glob} {
							if p != nil {
								all = append(all, p)
							}
						}
					}
				}
			}
		}
	}
	if len(all) < 100 {
		t.Fatalf("only %d expressions", len(all))
	}
	// Text made from the expressions themselves comes close to matching.
	var texts []string
	split := regexp.MustCompile(`[|()^$\\]+`)
	for _, p := range all {
		for _, s := range split.Split(p.re.String(), -1) {
			texts = append(texts, s, strings.ToUpper(s), "/tmp/"+s, "sh -c "+s+" x", s+".py")
		}
	}
	slices.Sort(texts)
	texts = slices.Compact(texts)
	var matches, skipped, next atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for i := next.Add(1) - 1; i < int64(len(all)); i = next.Add(1) - 1 {
				p := all[i]
				for _, s := range texts {
					want := p.re.MatchString(s)
					if want {
						matches.Add(1)
					}
					if !p.possible(s) {
						skipped.Add(1)
						if want {
							t.Errorf("%q matches %q, but %q are not found", p.re, s, p.needles)
							return
						}
					}
				}
			}
		})
	}
	wg.Wait()
	t.Logf("%d expressions, %d texts: %d matches, %d skipped", len(all), len(texts), matches.Load(), skipped.Load())
}
