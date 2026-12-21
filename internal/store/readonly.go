package store

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"sort"
)

// IsLogDir reports whether dir looks like a Log's own directory (it holds an
// active segment, a manifest, or at least one sealed segment).
func IsLogDir(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, activeName)); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(dir, manifestName)); err == nil {
		return true
	}
	segs, _ := filepath.Glob(filepath.Join(dir, segPrefix+"*"+segSuffix))
	return len(segs) > 0
}

// ScanLogDir walks every record of a Log directory read-only, without opening
// it for writing, so it is safe to run against a log a live monitor is
// appending to. It reads sealed segments (oldest first) then the active
// segment, or the reverse with newestFirst. It never creates or modifies a
// file, which is what the `report` command needs.
func ScanLogDir(dir string, newestFirst bool, fn func(rec []byte) bool) error {
	// Sealed segments, ordered by sequence from their file names.
	segFiles, _ := filepath.Glob(filepath.Join(dir, segPrefix+"*"+segSuffix))
	sort.Strings(segFiles) // zero-padded sequence => lexical == numeric order

	active := readActiveFile(filepath.Join(dir, activeName))

	if newestFirst {
		for i := len(active) - 1; i >= 0; i-- {
			if !fn(active[i]) {
				return nil
			}
		}
		for i := len(segFiles) - 1; i >= 0; i-- {
			if cont, err := scanSegment(segFiles[i], true, fn); err != nil || !cont {
				return err
			}
		}
		return nil
	}
	for _, sf := range segFiles {
		if cont, err := scanSegment(sf, false, fn); err != nil || !cont {
			return err
		}
	}
	for _, line := range active {
		if !fn(line) {
			return nil
		}
	}
	return nil
}

func readActiveFile(path string) [][]byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out [][]byte
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		out = append(out, append([]byte(nil), line...))
	}
	return out
}

// ResolveLogDir maps a user-supplied path to the directory that actually holds
// a Log's segments: the path itself when it is a log directory, else its
// "events" sub-directory (the timeline's log name) when that is one.
func ResolveLogDir(path string) (string, bool) {
	if IsLogDir(path) {
		return path, true
	}
	if sub := filepath.Join(path, "events"); IsLogDir(sub) {
		return sub, true
	}
	return path, false
}
