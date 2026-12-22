package sigstatus

import (
	"crypto/sha256"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/perch/perch/internal/clamav"
)

// Change is a source file that no longer matches what was loaded.
type Change struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // "changed", "added" or "removed"
}

type stamp struct {
	size  int64
	mtime time.Time
}

type fileState struct {
	loaded stamp
	sum    [sha256.Size]byte
	hashed bool
	// The last comparison, so an unchanged difference is not rehashed.
	seen    stamp
	changed bool
}

// fileSet fingerprints the files an engine loads from its paths.
type fileSet struct {
	paths []string
	list  func(path string) []string
	files map[string]*fileState
}

func newFileSet(paths []string, list func(string) []string) *fileSet {
	s := &fileSet{paths: paths, list: list, files: map[string]*fileState{}}
	for _, f := range s.expand() {
		st, ok := statFile(f)
		if !ok {
			continue
		}
		sum, err := hashFile(f)
		s.files[f] = &fileState{loaded: st, seen: st, sum: sum, hashed: err == nil}
	}
	return s
}

func (s *fileSet) expand() []string {
	var out []string
	for _, p := range s.paths {
		out = append(out, s.list(p)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// changes compares the disk with the snapshot. Content is only hashed when
// the size is the same but the modification time moved.
func (s *fileSet) changes() []Change {
	var out []Change
	present := map[string]bool{}
	for _, f := range s.expand() {
		now, ok := statFile(f)
		if !ok {
			continue
		}
		present[f] = true
		old, known := s.files[f]
		if !known {
			out = append(out, Change{f, "added"})
			continue
		}
		if now != old.seen {
			old.seen = now
			old.changed = now.size != old.loaded.size
			if !old.changed && now != old.loaded {
				sum, err := hashFile(f)
				old.changed = err != nil || !old.hashed || sum != old.sum
			}
		}
		if old.changed {
			out = append(out, Change{f, "changed"})
		}
	}
	for f := range s.files {
		if !present[f] {
			out = append(out, Change{f, "removed"})
		}
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	return out
}

func statFile(path string) (stamp, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return stamp{}, false
	}
	return stamp{fi.Size(), fi.ModTime()}, true
}

func hashFile(path string) (sum [sha256.Size]byte, err error) {
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	h.Sum(sum[:0])
	return sum, nil
}

// The listers mirror how each loader expands a path.

// walkExt lists files with one of the extensions below path; a path that is
// itself a file is always included.
func walkExt(exts ...string) func(string) []string {
	return func(root string) []string {
		var out []string
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if path == root || slices.Contains(exts, strings.ToLower(filepath.Ext(path))) {
				out = append(out, path)
			}
			return nil
		})
		return out
	}
}

// listClam lists the database files directly under path.
func listClam(path string) []string {
	ents, err := os.ReadDir(path)
	if err != nil {
		return []string{path}
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && clamav.Supported(e.Name()) {
			out = append(out, filepath.Join(path, e.Name()))
		}
	}
	return out
}
