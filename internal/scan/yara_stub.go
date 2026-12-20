//go:build !yara

package scan

import (
	"errors"
	"os"

	"github.com/philonitor/philonitor/internal/intel"
)

// YaraSupported reports whether this binary was built with libyara.
const YaraSupported = false

// LoadYara is unavailable without the "yara" build tag.
func LoadYara(paths []string, extra []intel.YaraRule) (*Yara, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	return nil, errors.New("YARA support not compiled in: rebuild with -tags yara (needs libyara-dev)")
}

// Yara is a compiled rule set (stub).
type Yara struct{}

func (*Yara) Count() int                                        { return 0 }
func (*Yara) Skipped() []string                                 { return nil }
func (*Yara) ScanFile(f *os.File, path string) ([]Match, error) { return nil, nil }
func (*Yara) Close()                                            {}
