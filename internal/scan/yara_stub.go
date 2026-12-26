//go:build !yara

package scan

import (
	"errors"
	"os"

	"github.com/perch/perch/internal/intel"
)

// YaraSupported reports whether this binary was built with libyara.
const YaraSupported = false

// LoadYara is unavailable without the "yara" build tag.
func LoadYara(paths []string, extra []intel.YaraRule) (*Yara, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	return nil, errors.New("YARA support not compiled in: this is a pure-Go build (make build-pure); use the default build (make build / -tags yara, needs libyara-dev) for YARA")
}

// Yara is a compiled rule set (stub).
type Yara struct{}

func (*Yara) Count() int                                        { return 0 }
func (*Yara) Skipped() []YaraSkip                               { return nil }
func (*Yara) Rules() []YaraRuleInfo                             { return nil }
func (*Yara) ScanFile(f *os.File, path string) ([]Match, error) { return nil, nil }
func (*Yara) ScanMem(data []byte, path string) ([]Match, error) { return nil, nil }
func (*Yara) Close()                                            {}
