// Package response implements active responses: killing processes,
// quarantining files and blocking executables (via the BPF LSM enforcer
// when available, otherwise by killing on sight).
package response

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/perch/perch/internal/scan"
)

// QuarantineEntry describes a quarantined file.
type QuarantineEntry struct {
	ID       string      `json:"id"`
	Path     string      `json:"path"`
	SHA256   string      `json:"sha256"`
	Size     int64       `json:"size"`
	Mode     fs.FileMode `json:"mode"`
	UID      int         `json:"uid"`
	GID      int         `json:"gid"`
	Time     time.Time   `json:"time"`
	Reason   string      `json:"reason"`
	Detector string      `json:"detector,omitempty"`
}

// Quarantine stores files moved out of harm's way. Contents are kept
// owner-read-only (no execute bit) inside a 0700 directory, and restored
// with their original mode and owner.
type Quarantine struct{ dir string }

// OpenQuarantine opens (creating) a quarantine directory.
func OpenQuarantine(dir string) (*Quarantine, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &Quarantine{dir: dir}, nil
}

// Dir returns the quarantine directory.
func (q *Quarantine) Dir() string { return q.dir }

func newID() string {
	var b [6]byte
	rand.Read(b[:])
	return time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

// Add moves path into quarantine.
func (q *Quarantine) Add(path, reason, detector string) (QuarantineEntry, error) {
	return q.add(path, reason, detector, nil)
}

// AddScanned is Add, but only if path still names the file that was scanned.
// It may not: a process in a container or chroot reports paths of its own.
func (q *Quarantine) AddScanned(path string, key scan.FileKey, reason, detector string) (QuarantineEntry, error) {
	return q.add(path, reason, detector, &key)
}

func (q *Quarantine) add(path, reason, detector string, want *scan.FileKey) (QuarantineEntry, error) {
	path = filepath.Clean(path)
	src, err := os.Open(path)
	if err != nil {
		return QuarantineEntry{}, err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return QuarantineEntry{}, err
	}
	if !st.Mode().IsRegular() {
		return QuarantineEntry{}, fmt.Errorf("%s: not a regular file", path)
	}
	if want != nil {
		if k, _, err := scan.KeyOf(src); err != nil || k.Dev != want.Dev || k.Ino != want.Ino {
			return QuarantineEntry{}, fmt.Errorf("%s is not the file that was scanned (is the process in a container or chroot?)", path)
		}
	}
	e := QuarantineEntry{ID: newID(), Path: path, Size: st.Size(), Mode: st.Mode().Perm() | st.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky),
		Time: time.Now().UTC(), Reason: reason, Detector: detector, UID: -1, GID: -1}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		e.UID, e.GID = int(sys.Uid), int(sys.Gid)
	}
	dir := filepath.Join(q.dir, e.ID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return e, err
	}
	data := filepath.Join(dir, "data")
	// Copy (and hash) first, then remove the original: a rename would keep
	// hard links pointing at the same inode elsewhere usable.
	dst, err := os.OpenFile(data, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		os.RemoveAll(dir)
		return e, err
	}
	d, err := scan.HashReader(io.TeeReader(src, dst))
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.RemoveAll(dir)
		return e, err
	}
	e.SHA256 = d.SHA256
	meta, _ := json.MarshalIndent(e, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), meta, 0o600); err != nil {
		os.RemoveAll(dir)
		return e, err
	}
	// Neutralise every link to the inode, then unlink this one.
	if err := src.Chmod(0); err != nil && !errors.Is(err, fs.ErrPermission) {
		return e, err
	}
	if err := os.Remove(path); err != nil {
		return e, fmt.Errorf("copied to quarantine but could not remove original: %w", err)
	}
	return e, nil
}

// List returns quarantined files, oldest first.
func (q *Quarantine) List() ([]QuarantineEntry, error) {
	ents, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	var out []QuarantineEntry
	for _, d := range ents {
		if e, err := q.Get(d.Name()); err == nil {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}

// Get returns one entry.
func (q *Quarantine) Get(id string) (QuarantineEntry, error) {
	var e QuarantineEntry
	if id == "" || filepath.Base(id) != id {
		return e, fmt.Errorf("invalid quarantine id %q", id)
	}
	data, err := os.ReadFile(filepath.Join(q.dir, id, "meta.json"))
	if err != nil {
		return e, err
	}
	return e, json.Unmarshal(data, &e)
}

// Restore puts a file back (to its original path unless to is given).
func (q *Quarantine) Restore(id, to string) (QuarantineEntry, error) {
	e, err := q.Get(id)
	if err != nil {
		return e, err
	}
	if to == "" {
		to = e.Path
	}
	if _, err := os.Lstat(to); err == nil {
		return e, fmt.Errorf("%s exists; restore elsewhere with -to", to)
	}
	src, err := os.Open(filepath.Join(q.dir, id, "data"))
	if err != nil {
		return e, err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return e, err
	}
	_, err = io.Copy(dst, src)
	if err == nil && e.UID >= 0 {
		err = dst.Chown(e.UID, e.GID)
	}
	if err == nil {
		err = dst.Chmod(e.Mode)
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(to)
		return e, err
	}
	return e, os.RemoveAll(filepath.Join(q.dir, id))
}

// Delete removes a quarantined file permanently.
func (q *Quarantine) Delete(id string) error {
	if _, err := q.Get(id); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(q.dir, id))
}
