package scan

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/perch/perch/internal/clamav"
)

// maxClam is how many ClamAV signatures are noted for one file. Only one is
// reported, but others are needed if that one is excluded.
const maxClam = 32

// ClamHit is a ClamAV signature that matched.
type ClamHit struct{ Name, By string }

// Prefer makes the result report a ClamAV signature that is not excluded, if
// there is one.
func (r *Result) Prefer(excluded func(signature string) bool) {
	if r.Clam == "" || !excluded(r.Clam) {
		return
	}
	for _, h := range r.clams {
		if !excluded(h.Name) {
			r.Clam, r.ClamBy = h.Name, h.By
			return
		}
	}
}

// Signature returns the YARA rule or ClamAV signature that an alert is about,
// "" if none.
func Signature(rule string, details map[string]any) string {
	id, name, _ := strings.Cut(rule, ":")
	switch id {
	case MetaYara.ID, MetaMemory.ID:
		return name
	case MetaClamAV.ID:
		name, _ = details["signature"].(string)
		return name
	}
	return ""
}

// clamContent compares the contents of f with ClamAV's body and logical
// signatures, and returns the names of those that match.
func clamContent(db *clamav.DB, f *os.File, size int64) (names []string, err error) {
	if st := db.Stats(); size <= 0 || st.Body+st.Logical == 0 {
		return nil, nil
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("clamav: mapping the file: %w", err)
	}
	defer syscall.Munmap(data)
	// Whoever cuts the file short meanwhile must not crash perch: reading
	// behind the new end is a fault.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if p := recover(); p != nil {
			if _, fault := p.(interface{ Addr() uintptr }); !fault {
				panic(p)
			}
			names, err = nil, fmt.Errorf("clamav: the file changed while it was read")
		}
	}()
	return db.MatchAll(data, maxClam)
}
