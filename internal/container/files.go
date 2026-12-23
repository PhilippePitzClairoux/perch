package container

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

func openRoot(pid uint32) (int, error) {
	return unix.Open("/proc/"+strconv.FormatUint(uint64(pid), 10)+"/root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// openIn opens path below root the way a process with that root would:
// symlinks cannot lead out of it.
func openIn(root int, path string, flags int) (int, error) {
	return unix.Openat2(root, path, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS})
}

type fileID struct{ dev, ino uint64 }

func idOf(fd int) (fileID, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return fileID{}, false
	}
	return fileID{st.Dev, st.Ino}, true
}

// isHostRoot reports whether fd is the root directory of perch or of init.
func isHostRoot(fd int) bool {
	id, ok := idOf(fd)
	if !ok {
		return true
	}
	for _, p := range []string{"/", "/proc/1/root"} {
		var st unix.Stat_t
		if unix.Stat(p, &st) == nil && id == (fileID{st.Dev, st.Ino}) {
			return true
		}
	}
	return false
}

// onHostRoot reports whether pid has the host's root directory. It says yes
// when in doubt, such as when the process has exited.
func onHostRoot(pid uint32) bool {
	fd, err := openRoot(pid)
	if err != nil {
		return true
	}
	defer unix.Close(fd)
	return isHostRoot(fd)
}

func mountOf(fd int) (uint64, bool) {
	var st unix.Statx_t
	err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &st)
	return st.Mnt_id, err == nil && st.Mask&unix.STATX_MNT_ID != 0
}

// Private reports whether every path, as pid sees it, is part of its
// container's own file system rather than of the host or a mount. It says no
// when in doubt.
func (r *Resolver) Private(pid uint32, paths ...string) bool {
	root, err := openRoot(pid)
	if err != nil {
		root, err = r.inheritedRoot(pid)
	}
	if err != nil {
		return false
	}
	defer unix.Close(root)
	mnt, ok := mountOf(root)
	if !ok || isHostRoot(root) {
		return false
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) || !onMount(root, p, mnt) {
			return false
		}
	}
	return len(paths) > 0
}

// onMount looks at path, or at its closest parent if it is gone.
func onMount(root int, path string, mnt uint64) bool {
	for {
		fd, err := openIn(root, path, unix.O_PATH)
		if err == nil {
			m, ok := mountOf(fd)
			unix.Close(fd)
			return ok && m == mnt
		}
		if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) || path == "/" {
			return false
		}
		path = filepath.Dir(path)
	}
}

// Open opens a file as pid sees it. If pid is gone, another process of its
// container c will do.
func (r *Resolver) Open(c *event.Containment, pid uint32, path string) (*os.File, error) {
	root, _, err := r.rootOf(c, pid)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	fd, err := openIn(root, path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func (r *Resolver) inside(p proc.Process, c *event.Containment) bool {
	return p.Container != nil && p.Container.ID == c.ID
}

func (r *Resolver) parent(pid uint32) proc.Process {
	p, _ := r.procs.Get(pid)
	p, _ = r.procs.Get(p.PPID)
	return p
}

// inheritedRoot returns the root directory an exited process had, which is
// that of whoever started it. That holds only if nobody in the container has
// changed theirs, and if perch saw every process in between start.
func (r *Resolver) inheritedRoot(pid uint32) (int, error) {
	if r == nil {
		return -1, os.ErrProcessDone
	}
	p, _ := r.procs.Get(pid)
	c := p.Container
	if c == nil || !c.Verified {
		return -1, os.ErrProcessDone
	}
	r.mu.Lock()
	k := r.byID[c.ID]
	ok := k != nil && !k.moved
	r.mu.Unlock()
	for range 32 {
		if !ok || p.FromProc {
			break
		}
		if p, ok = r.procs.Get(p.PPID); !ok {
			break
		}
		if !r.inside(p, c) {
			fd, _, err := r.anyRoot(c)
			return fd, err
		}
		if fd, err := openRoot(p.PID); err == nil && !p.Exited {
			return fd, nil
		} else if err == nil {
			unix.Close(fd)
		}
	}
	return -1, os.ErrProcessDone
}

// anyRoot opens the root directory of a process that was started in the
// container from outside, such as its first.
func (r *Resolver) anyRoot(c *event.Containment) (int, uint32, error) {
	if r == nil || c == nil || !c.Verified {
		return -1, 0, os.ErrProcessDone
	}
	r.mu.Lock()
	k := r.byID[c.ID]
	dir := ""
	if k != nil {
		dir = k.dir
	}
	r.mu.Unlock()
	if dir == "" {
		return -1, 0, os.ErrProcessDone
	}
	b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	for _, f := range strings.Fields(string(b)) {
		n, err := strconv.ParseUint(f, 10, 32)
		if err != nil || n == 0 || r.inside(r.parent(uint32(n)), c) {
			continue
		}
		if fd, err := openRoot(uint32(n)); err == nil {
			if !isHostRoot(fd) {
				return fd, uint32(n), nil
			}
			unix.Close(fd)
		}
	}
	return -1, 0, os.ErrProcessDone
}

// Root is the root directory of a container.
type Root struct {
	*os.File
	whole bool // it is the top of its file system, not a folder of another one
}

// Root opens the root directory of pid, or of its container c if pid is gone.
func (r *Resolver) Root(c *event.Containment, pid uint32) (*Root, error) {
	fd, pid, err := r.rootOf(c, pid)
	if err != nil {
		return nil, err
	}
	root := &Root{File: os.NewFile(uintptr(fd), "/")}
	if mnt, ok := mountOf(fd); ok && pid != 0 {
		b, _ := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/mountinfo")
		root.whole = wholeMount(string(b), mnt)
	}
	return root, nil
}

// wholeMount reports whether the mount shows its file system from the top.
func wholeMount(mountinfo string, id uint64) bool {
	for line := range strings.Lines(mountinfo) {
		// ID, parent, device, folder of the file system, mount point, ...
		if f := strings.Fields(line); len(f) > 4 && f[0] == strconv.FormatUint(id, 10) {
			return f[3] == "/"
		}
	}
	return false
}

// rootOf opens the root directory of pid. If pid is gone, that of another
// process of its container c will do, whose ID is then returned.
func (r *Resolver) rootOf(c *event.Containment, pid uint32) (int, uint32, error) {
	fd, err := openRoot(pid)
	if err == nil || r == nil || c == nil {
		return fd, pid, err
	}
	if c.Verified {
		return r.anyRoot(c)
	}
	// Whoever set this container up can show any files in it anyway, so the
	// closest process above that is still there is good enough.
	for _, p := range r.procs.Ancestors(pid, 32) {
		if !r.inside(p, c) || p.Container.Owner != c.Owner {
			break
		}
		if fd, err := openRoot(p.PID); err == nil {
			return fd, p.PID, nil
		}
	}
	return -1, 0, os.ErrProcessDone
}

// OpenIn opens a file below root for reading. Symlinks cannot lead out of it.
func OpenIn(root *Root, path string) (*os.File, error) {
	fd, err := openIn(int(root.Fd()), path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// IsHostRoot reports whether root is the host's root directory. It says yes
// when in doubt.
func IsHostRoot(root *Root) bool { return isHostRoot(int(root.Fd())) }

// Mount returns the ID of the mount f was opened on.
func Mount(f *os.File) (id uint64, ok bool) { return mountOf(int(f.Fd())) }

// Created returns when the container with this root directory was created, if
// its file system tells. overlayfs does: the topmost layer is made for the
// container, after the files of the image were unpacked. Nobody can change it.
func Created(root *Root) (time.Time, bool) {
	fd := int(root.Fd())
	var fs unix.Statfs_t
	if !root.whole || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.OVERLAYFS_SUPER_MAGIC {
		return time.Time{}, false
	}
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &st) != nil || st.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}, false
	}
	return time.Unix(st.Btime.Sec, int64(st.Btime.Nsec)), true
}
