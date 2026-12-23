// Package container tells which container a process runs in, and opens files
// as that container sees them.
package container

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

// Resolver identifies containers by cgroup, which the kernel reports with
// every event, and falls back to the process tree. A nil Resolver finds none.
type Resolver struct {
	procs  *proc.Table
	mount  string // cgroup v2 mount point, "" if there is none
	own    string // the container perch itself runs in, which counts as the host
	engine func(id string) (name, image string, err error)

	mu       sync.Mutex
	byCgroup map[uint64]*event.Containment // nil for host cgroups
	byID     map[string]*known
	users    userEngines
}

// known is a container seen before.
type known struct {
	c     event.Containment
	dir   string // its cgroup directory, if that is what identified it
	moved bool   // a process in it changed its mounts or root directory
	tries int    // failed engine lookups
	retry time.Time
}

const maxCached = 4096

// NewResolver returns a resolver on top of the process table.
func NewResolver(procs *proc.Table) *Resolver {
	r := &Resolver{procs: procs, engine: newEngines().lookup, byCgroup: map[uint64]*event.Containment{}, byID: map[string]*known{}}
	for _, m := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
		var st unix.Statfs_t
		if unix.Statfs(m, &st) == nil && st.Type == unix.CGROUP2_SUPER_MAGIC {
			r.mount = m
			break
		}
	}
	if _, id, _ := r.fromPath(procCgroup(os.Getpid())); id != "" {
		r.own = id
	}
	return r
}

// Seed resolves the processes that were running before the monitor.
func (r *Resolver) Seed() {
	for _, pid := range r.procs.Live(time.Now()) {
		path := procCgroup(int(pid))
		c := r.fromCgroupPath(path)
		if c == nil {
			c = r.fromTree(pid, path != "")
		}
		if c != nil {
			r.procs.Update(pid, func(p *proc.Process) { p.Container = c })
		}
	}
}

// Of returns the container of a process in the table.
func (r *Resolver) Of(pid uint32) *event.Containment {
	if r == nil {
		return nil
	}
	p, _ := r.procs.Get(pid)
	return p.Container
}

// Observe fills in the event's container. Call it before anything else sees
// the event.
func (r *Resolver) Observe(ev event.Event) {
	h := ev.Hdr()
	if r == nil || h.PID == 0 {
		return
	}
	if e, ok := ev.(*event.Exec); ok {
		prev, known := r.procs.Get(h.PID)
		e.RuncInit = known && !prev.Exited && runcInit(&prev, e.Args) && strings.HasPrefix(e.Filename, "/proc/")
	}
	defer r.noteMoves(ev)
	c, found := r.fromCgroupID(h.CgroupID, h.PID)
	if c != nil {
		h.Container = c
		return
	}
	switch ev.(type) {
	case *event.Exec:
		h.Container = r.fromTree(h.PID, found)
	case *event.Fork:
		if p, ok := r.procs.Get(h.PPID); ok {
			h.Container = p.Container
		}
	default:
		if p, ok := r.procs.Get(h.PID); ok {
			h.Container = p.Container
		} else {
			h.Container = r.fromTree(h.PID, found)
		}
	}
}

// runcInit recognises runc starting a container: the host's runc forks and
// executes a sealed copy of itself. The process must have been running the
// real runc until now, so nothing else can pass for it.
func runcInit(prev *proc.Process, args []string) bool {
	return prev.Container == nil && filepath.Base(prev.Exe) == "runc" && RootOwned(prev.Exe) &&
		slices.Equal(args, []string{"runc", "init"})
}

// noteMoves marks a container whose processes may see different files for the
// same path. Setting the container up does not count.
func (r *Resolver) noteMoves(ev event.Event) {
	s, ok := ev.(*event.Syscall)
	if !ok || s.Container == nil {
		return
	}
	switch s.Name {
	case "chroot", "pivot_root", "setns", "mount", "move_mount", "umount2":
	default:
		return
	}
	if p, ok := r.procs.Get(s.PID); ok && p.Setup {
		return
	}
	r.mu.Lock()
	if k := r.byID[s.Container.ID]; k != nil {
		k.moved = true
	}
	r.mu.Unlock()
}

// fromCgroupID resolves a cgroup by the ID in an event. found reports whether
// the cgroup could be looked at; the last process of a container may have
// taken it along.
func (r *Resolver) fromCgroupID(id uint64, pid uint32) (c *event.Containment, found bool) {
	if id == 0 || r.mount == "" {
		return nil, false
	}
	r.mu.Lock()
	c, hit := r.byCgroup[id]
	r.mu.Unlock()
	if !hit {
		path := r.cgroupPath(id, pid)
		if path == "" {
			return nil, false
		}
		c = r.fromCgroupPath(path)
		r.mu.Lock()
		if len(r.byCgroup) >= maxCached {
			clear(r.byCgroup)
		}
		r.byCgroup[id] = c
		r.mu.Unlock()
		return c, true
	}
	if c != nil && c.Verified {
		if d := r.describe(c.ID); d != nil {
			return d, true
		}
	}
	if c != nil && c.Owner != 0 {
		return r.users.describe(*c), true
	}
	return c, true
}

// cgroupPath finds a cgroup's path below the mount point by its ID.
func (r *Resolver) cgroupPath(id uint64, pid uint32) string {
	if m, err := unix.Open(r.mount, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
		defer unix.Close(m)
		const fileidKernfs = 0xfe
		h := unix.NewFileHandle(fileidKernfs, binary.NativeEndian.AppendUint64(nil, id))
		if fd, err := unix.OpenByHandleAt(m, h, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC); err == nil {
			defer unix.Close(fd)
			if p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd)); err == nil {
				return cleanCgroup(strings.TrimPrefix(p, r.mount))
			}
		}
	}
	// The process may have moved since the event, so compare the IDs.
	p := procCgroup(int(pid))
	var st unix.Stat_t
	if p == "" || unix.Stat(r.mount+p, &st) != nil || st.Ino != id {
		return ""
	}
	return p
}

func procCgroup(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			return cleanCgroup(p)
		}
	}
	return ""
}

func cleanCgroup(p string) string { return filepath.Clean("/" + strings.TrimSuffix(p, " (deleted)")) }

var (
	hexID    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	scopeID  = regexp.MustCompile(`^(docker|libpod|crio|cri-containerd|nerdctl)-([0-9a-f]{64})(\.scope)?$`)
	lxcName  = regexp.MustCompile(`^lxc\.payload\.(.+)$`)
	nspName  = regexp.MustCompile(`^systemd-nspawn@(.+)\.service$`)
	runtimes = map[string]string{"libpod": "podman", "crio": "cri-o", "cri-containerd": "containerd"}
)

// fromPath finds the outermost container in a cgroup path, other than the one
// perch runs in. Outermost, because a container can create cgroups with any
// name below its own. dir is the path up to that container.
func (r *Resolver) fromPath(path string) (runtime, id, dir string) {
	prev := ""
	for i, seg := range strings.Split(path, "/") {
		runtime, id = "", ""
		if m := scopeID.FindStringSubmatch(seg); m != nil {
			runtime, id = m[1], m[2]
			if n := runtimes[runtime]; n != "" {
				runtime = n
			}
		} else if hexID.MatchString(seg) {
			runtime, id = "containerd", seg // Kubernetes and plain containerd
			if prev == "docker" {
				runtime = "docker"
			} else if strings.HasPrefix(prev, "libpod") {
				runtime = "podman"
			}
		} else if m := lxcName.FindStringSubmatch(seg); m != nil {
			runtime, id = "lxc", m[1]
		} else if m := nspName.FindStringSubmatch(seg); m != nil {
			runtime, id = "nspawn", m[1]
		}
		if id != "" && id != r.own {
			return runtime, id, strings.Join(strings.Split(path, "/")[:i+1], "/")
		}
		prev = seg
	}
	return "", "", ""
}

func (r *Resolver) fromCgroupPath(path string) *event.Containment {
	runtime, id, dir := r.fromPath(path)
	if id == "" {
		return nil
	}
	var st unix.Stat_t
	full := r.mount + dir
	c := event.Containment{Runtime: runtime, ID: id}
	if unix.Stat(full, &st) == nil {
		c.Verified, c.Owner = st.Uid == 0, st.Uid
	}
	return r.remember(c, full)
}

// fromTree looks for a container runtime among the ancestors. cgroupSeen
// means the process is in a cgroup that names no container; then the runtime
// itself, which prepares the container from the host, must not count.
func (r *Resolver) fromTree(pid uint32, cgroupSeen bool) *event.Containment {
	for _, a := range r.procs.Ancestors(pid, 32) {
		c, ok := proc.MatchContainer(a.Comm, a.Cmdline())
		if !ok {
			continue
		}
		if c.ID != "" && c.ID == r.own || cgroupSeen && onHostRoot(pid) && !r.exitedIn(pid, &c) {
			return nil
		}
		// Anyone can give a process this name. Only root can have started a
		// root-owned runtime as root outside a container.
		c.Verified = a.UID == 0 && a.Container == nil && RootOwned(a.Exe) &&
			strings.HasPrefix(filepath.Base(a.Exe), c.Supervisor)
		if a.Container == nil {
			c.Owner = a.UID // 0, so unknown, for root
		}
		if c.ID == "" {
			return &c
		}
		return r.remember(c, "")
	}
	return nil
}

// exitedIn reports whether pid is gone and was started inside container c. Its
// root directory cannot be looked at any more then, but nothing else shows
// that it had left.
func (r *Resolver) exitedIn(pid uint32, c *event.Containment) bool {
	p, ok := r.procs.Get(pid)
	if !ok || !r.inside(p, c) {
		return false
	}
	fd, err := openRoot(pid)
	if err == nil {
		unix.Close(fd)
	}
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH)
}

// RootOwned reports whether path is a regular file that only root can change.
func RootOwned(path string) bool {
	var st unix.Stat_t
	return filepath.IsAbs(path) && unix.Lstat(path, &st) == nil &&
		st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == 0 && st.Mode&0o022 == 0
}

// remember records a container and returns what is known about it.
func (r *Resolver) remember(c event.Containment, dir string) *event.Containment {
	if !c.Verified {
		if c.Owner != 0 {
			return r.users.describe(c)
		}
		return &c // a copy of a real ID must not borrow that container's name
	}
	r.mu.Lock()
	k := r.byID[c.ID]
	if k == nil {
		if len(r.byID) >= maxCached {
			clear(r.byID)
		}
		k = &known{c: c}
		r.byID[c.ID] = k
	}
	if k.dir == "" && dir != "" {
		k.dir, k.c.Runtime, k.c.Supervisor = dir, c.Runtime, ""
	}
	r.mu.Unlock()
	return r.describe(c.ID)
}

// describe returns a known container, asking the engine for its name first.
func (r *Resolver) describe(id string) *event.Containment {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := r.byID[id]
	if k == nil {
		return nil
	}
	if k.c.Name == "" && k.tries < 3 && hexID.MatchString(id) && !time.Now().Before(k.retry) {
		// Held under the lock, on the event path: it is one short local
		// request per container, and the first command should carry the name.
		if name, image, err := r.engine(id); err == nil {
			k.c.Name, k.c.Image = name, image
		} else {
			k.tries, k.retry = k.tries+1, time.Now().Add(5*time.Second)
		}
	}
	c := k.c
	return &c
}
