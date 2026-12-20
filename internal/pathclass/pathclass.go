// Package pathclass classifies an absolute filesystem path into a small set of
// coarse categories by prefix. Classification is allocation-free and touches no
// disk, so the hot event path can make instant decisions — for example skip
// hashing a pseudo-filesystem path, or tag an alert's path as living under a
// home directory — without an extra syscall.
//
// The categories are deliberately coarse: they answer "roughly where does this
// live?", not "what is it?". A path that matches nothing is Other.
package pathclass

// Class is a coarse location category for a path.
type Class uint8

const (
	Other   Class = iota // anything not matched below
	System               // /usr /bin /sbin /lib* /opt /etc /boot — packaged/system areas
	Home                 // /home/<user>/… and /root/…
	Tmp                  // /tmp /var/tmp /dev/shm — world-writable drop zones
	Runtime              // /run /var/run — tmpfs runtime state
	Proc                 // /proc — process pseudo-filesystem
	Sys                  // /sys — kernel pseudo-filesystem
	Dev                  // /dev — device nodes (excludes /dev/shm, which is Tmp)
)

var names = [...]string{
	Other:   "OTHER",
	System:  "SYSTEM",
	Home:    "HOME",
	Tmp:     "TMP",
	Runtime: "RUNTIME",
	Proc:    "PROC",
	Sys:     "SYS",
	Dev:     "DEV",
}

// String returns the category's stable upper-case name.
func (c Class) String() string {
	if int(c) < len(names) {
		return names[c]
	}
	return "OTHER"
}

// under reports whether p is dir itself or a path below it (dir has no trailing
// slash, e.g. "/proc").
func under(p, dir string) bool {
	if len(p) < len(dir) || p[:len(dir)] != dir {
		return false
	}
	return len(p) == len(dir) || p[len(dir)] == '/'
}

// Of classifies an absolute path. The order resolves the overlaps that matter:
// /dev/shm is Tmp (not Dev), /var/tmp is Tmp and /var/run is Runtime (not
// swallowed by a broader /var rule, which does not exist). A relative or empty
// path is Other.
func Of(p string) Class {
	if p == "" || p[0] != '/' {
		return Other
	}
	switch {
	case under(p, "/proc"):
		return Proc
	case under(p, "/sys"):
		return Sys
	case under(p, "/dev/shm"):
		return Tmp
	case under(p, "/dev"):
		return Dev
	case under(p, "/run"), under(p, "/var/run"):
		return Runtime
	case under(p, "/tmp"), under(p, "/var/tmp"):
		return Tmp
	case under(p, "/home"), under(p, "/root"):
		return Home
	case isSystem(p):
		return System
	}
	return Other
}

// systemDirs are the top-level areas owned by the OS / package manager where
// executables normally live.
var systemDirs = []string{
	"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/opt", "/etc", "/boot",
}

func isSystem(p string) bool {
	for _, d := range systemDirs {
		if under(p, d) {
			return true
		}
	}
	return false
}

// SkipScan reports whether a path lives on a pseudo-filesystem where whole-file
// hashing is pointless or unsafe — /proc, /sys and /dev device nodes. Callers
// on the event path use it to avoid opening and hashing such paths. It never
// skips Tmp (including /dev/shm) or Runtime, which are real, writable, and
// common malware drop zones.
func SkipScan(p string) bool {
	switch Of(p) {
	case Proc, Sys, Dev:
		return true
	}
	return false
}
