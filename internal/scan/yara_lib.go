//go:build yara

package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	yara "github.com/hillu/go-yara/v4"

	"github.com/perch/perch/internal/intel"
)

// YaraSupported reports whether this binary was built with libyara.
const YaraSupported = true

// Yara is a compiled rule set; ScanFile is safe for concurrent use.
type Yara struct {
	rules   *yara.Rules
	count   int
	infos   []YaraRuleInfo
	skipped []YaraSkip
}

// externals are defined so rule sets written for other scanners (LOKI,
// THOR, signature-base) compile; they are set per scanned file.
var externals = map[string]any{"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}

func newCompiler() (*yara.Compiler, error) {
	c, err := yara.NewCompiler()
	if err != nil {
		return nil, err
	}
	for k, v := range externals {
		if err := c.DefineVariable(k, v); err != nil {
			c.Destroy()
			return nil, err
		}
	}
	return c, nil
}

type yaraSource struct{ name, ns, text string }

// LoadYara compiles .yar/.yara files (and directories of them) plus rules
// distributed by threat-intel feeds. Sources that fail to compile are
// skipped and listed by Skipped, so one bad community rule does not
// disable the rest. It returns nil, nil when there is nothing to load.
func LoadYara(paths []string, extra []intel.YaraRule) (*Yara, error) {
	var srcs []yaraSource
	for _, p := range paths {
		err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ext := strings.ToLower(filepath.Ext(path))
			if d.IsDir() || ext != ".yar" && ext != ".yara" && path != p {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			srcs = append(srcs, yaraSource{path, "file", string(data)})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	for i, r := range extra {
		srcs = append(srcs, yaraSource{r.Source + ":" + r.Name, fmt.Sprintf("intel%d", i), r.Text})
	}
	if len(srcs) == 0 {
		return nil, nil
	}
	y := &Yara{}
	origin := map[string]string{} // namespace/rule -> source
	c, err := newCompiler()
	if err != nil {
		return nil, err
	}
	for _, s := range srcs {
		// A failed AddString poisons the compiler, so try each source on a
		// scratch compiler first.
		probe, err := newCompiler()
		if err != nil {
			return nil, err
		}
		err = probe.AddString(s.text, s.ns)
		if err == nil {
			// All files share one namespace, so this is the only point where
			// a rule can still be traced to the source that defined it.
			if pr, e := probe.GetRules(); e == nil {
				for _, r := range pr.GetRules() {
					origin[s.ns+"/"+r.Identifier()] = s.name
				}
				pr.Destroy()
			}
		}
		probe.Destroy()
		if err != nil {
			y.skipped = append(y.skipped, YaraSkip{s.name, err.Error()})
			continue
		}
		if err := c.AddString(s.text, s.ns); err != nil {
			// Duplicate identifiers across files only show up here.
			c.Destroy()
			return nil, fmt.Errorf("yara: %s: %w (rename the duplicate rule)", s.name, err)
		}
	}
	rules, err := c.GetRules()
	c.Destroy()
	if err != nil {
		return nil, err
	}
	y.rules = rules
	compiled := rules.GetRules()
	y.count = len(compiled)
	for i := range compiled {
		r := &compiled[i]
		info := YaraRuleInfo{
			Name: r.Identifier(), Source: origin[r.Namespace()+"/"+r.Identifier()],
			Feed: r.Namespace() != "file", Tags: r.Tags(), Private: r.IsPrivate(), Meta: map[string]string{},
		}
		for _, m := range r.Metas() {
			info.Meta[m.Identifier] = fmt.Sprint(m.Value)
		}
		y.infos = append(y.infos, info)
	}
	return y, nil
}

func (y *Yara) Count() int {
	if y == nil {
		return 0
	}
	return y.count
}

// Skipped lists the sources that did not compile.
func (y *Yara) Skipped() []YaraSkip {
	if y == nil {
		return nil
	}
	return y.skipped
}

// Rules describes the compiled rules.
func (y *Yara) Rules() []YaraRuleInfo {
	if y == nil {
		return nil
	}
	return y.infos
}

// ScanFile matches the open file f (path is used for the externals).
func (y *Yara) ScanFile(f *os.File, path string) ([]Match, error) {
	return y.scan(path, func(s *yara.Scanner) error {
		if _, err := f.Seek(0, 0); err != nil {
			return err
		}
		return s.ScanFileDescriptor(f.Fd())
	})
}

// ScanMem matches data, from the memory of the program at path.
func (y *Yara) ScanMem(data []byte, path string) ([]Match, error) {
	return y.scan(path, func(s *yara.Scanner) error { return s.ScanMem(data) })
}

func (y *Yara) scan(path string, run func(*yara.Scanner) error) ([]Match, error) {
	if y == nil || y.rules == nil {
		return nil, nil
	}
	s, err := yara.NewScanner(y.rules)
	if err != nil {
		return nil, err
	}
	defer s.Destroy()
	base := filepath.Base(path)
	ext := strings.TrimPrefix(filepath.Ext(base), ".")
	for k, v := range map[string]any{"filename": base, "filepath": path, "extension": ext, "filetype": "", "owner": ""} {
		s.DefineVariable(k, v)
	}
	var mr yara.MatchRules
	s.SetCallback(&mr).SetTimeout(30 * time.Second)
	if err := run(s); err != nil {
		return nil, err
	}
	out := make([]Match, 0, len(mr))
	for _, m := range mr {
		meta := map[string]string{}
		for _, kv := range m.Metas {
			meta[kv.Identifier] = fmt.Sprint(kv.Value)
		}
		out = append(out, Match{Rule: m.Rule, Namespace: m.Namespace, Tags: m.Tags, Meta: meta})
	}
	return out, nil
}

func (y *Yara) Close() {
	if y != nil && y.rules != nil {
		y.rules.Destroy()
	}
}
