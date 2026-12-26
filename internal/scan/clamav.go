package scan

import (
	"fmt"
	"os"
	"runtime/debug"
	"syscall"

	"github.com/perch/perch/internal/clamav"
)

// clamContent compares the contents of f with ClamAV's body and logical
// signatures.
func clamContent(db *clamav.DB, f *os.File, size int64) (name string, ok bool, err error) {
	if st := db.Stats(); size <= 0 || st.Body+st.Logical == 0 {
		return "", false, nil
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_PRIVATE)
	if err != nil {
		return "", false, fmt.Errorf("clamav: mapping the file: %w", err)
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
			name, ok, err = "", false, fmt.Errorf("clamav: the file changed while it was read")
		}
	}()
	return db.MatchContent(data)
}
