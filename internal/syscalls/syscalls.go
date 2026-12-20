// Package syscalls provides x86_64 syscall number/name lookups.
package syscalls

import "strconv"

// numbers is the inverse of names.
var numbers = func() map[string]uint64 {
	m := make(map[string]uint64, len(names))
	for nr, n := range names {
		m[n] = nr
	}
	return m
}()

// Name returns the syscall name for nr, or "syscall_<nr>" if unknown.
func Name(nr uint64) string {
	if n, ok := names[nr]; ok {
		return n
	}
	return "syscall_" + strconv.FormatUint(nr, 10)
}

// Number returns the syscall number for name.
func Number(name string) (uint64, bool) {
	nr, ok := numbers[name]
	return nr, ok
}
