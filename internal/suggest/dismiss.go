package suggest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
)

// DismissedEntry identifies one exclusion suggestion the operator has cleared.
// It mirrors the fields that give a Candidate its identity.
type DismissedEntry struct {
	Rule      string `json:"rule"`
	Exe       string `json:"exe,omitempty"`
	Comm      string `json:"comm,omitempty"`
	Container string `json:"container,omitempty"`
}

// Dismissed is a persisted set of cleared suggestion identities. FromTimeline
// filters its candidates against it, so a suggestion the operator has cleared
// does not reappear on the next scan. The zero value is not usable; build one
// with LoadDismissed or newDismissed.
type Dismissed struct {
	entries []DismissedEntry
	keys    map[string]bool
}

func newDismissed(es []DismissedEntry) *Dismissed {
	d := &Dismissed{keys: map[string]bool{}}
	for _, e := range es {
		d.add(e)
	}
	return d
}

func (d *Dismissed) add(e DismissedEntry) bool {
	k, kexe, kcomm := groupKey(e.Rule, e.Exe, e.Comm, e.Container)
	if d.keys[k] {
		return false
	}
	d.keys[k] = true
	d.entries = append(d.entries, DismissedEntry{Rule: e.Rule, Exe: kexe, Comm: kcomm, Container: e.Container})
	return true
}

// Add records a candidate as cleared and reports whether it was newly added.
func (d *Dismissed) Add(c Candidate) bool {
	return d.add(DismissedEntry{Rule: c.Rule, Exe: c.Exe, Comm: c.Comm, Container: c.Container})
}

// Has reports whether the candidate has been cleared. Nil-safe.
func (d *Dismissed) Has(c Candidate) bool {
	if d == nil {
		return false
	}
	k, _, _ := groupKey(c.Rule, c.Exe, c.Comm, c.Container)
	return d.keys[k]
}

// Len is the number of cleared suggestions. Nil-safe.
func (d *Dismissed) Len() int {
	if d == nil {
		return 0
	}
	return len(d.entries)
}

// Entries returns a copy of the cleared entries.
func (d *Dismissed) Entries() []DismissedEntry {
	if d == nil {
		return nil
	}
	return append([]DismissedEntry(nil), d.entries...)
}

type dismissedFile struct {
	Dismissed []DismissedEntry `json:"dismissed"`
}

// LoadDismissed reads the cleared-suggestions file. A missing or empty file
// yields an empty set.
func LoadDismissed(path string) (*Dismissed, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return newDismissed(nil), nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return newDismissed(nil), nil
	}
	var f dismissedFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return newDismissed(f.Dismissed), nil
}

// SaveDismissed writes the set atomically (0600). A nil or empty set writes an
// empty list, which is how "reset" (un-clear everything) is persisted.
func SaveDismissed(path string, d *Dismissed) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(dismissedFile{Dismissed: d.Entries()}, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
