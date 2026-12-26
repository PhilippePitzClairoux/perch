package response

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/scan"
)

// killTree kills a process and all that it started. more are processes that
// belong to it as well, even if they were made to look otherwise: a program that
// goes to the background gets another parent. With preview, it only looks.
func (r *Responder) killTree(root process, more []process, reason string, c *event.Containment, preview bool) Action {
	if ticks, _ := startOf(root.pid); ticks != root.start {
		return Action{Kind: "kill", PID: root.pid, Detail: reason, Err: "the process had already ended"}
	}
	// Checks everything, and that the process is not a protected one.
	a := r.kill(root.pid, scan.FileKey{}, reason, c, true)
	if a.Err != "" {
		return a
	}
	fds := map[int]int{} // of the processes to end
	defer func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}()
	// take adds a process, if belongs still holds once it cannot be replaced by
	// another with the same number. It is stopped, so that it cannot start more.
	take := func(pid int, belongs func() bool) {
		if _, ok := fds[pid]; ok || len(fds) >= maxTree {
			return
		}
		fd, err := unix.PidfdOpen(pid, 0)
		if err != nil {
			return
		}
		if !belongs() {
			unix.Close(fd)
			return
		}
		fds[pid] = fd
		if !preview {
			unix.PidfdSendSignal(fd, unix.SIGSTOP, nil, 0)
		}
	}
	take(int(root.pid), func() bool { t, _ := startOf(root.pid); return t == root.start })
	for _, p := range more {
		if r.mayEnd(int(p.pid), c) {
			take(int(p.pid), func() bool { t, _ := startOf(p.pid); return t == p.start })
		}
	}
	// Until there are no new ones: some may have started between two looks.
	for range 10 {
		before := len(fds)
		parents := parentOfAll()
		for grown := true; grown; {
			grown = false
			for pid, ppid := range parents {
				if _, ok := fds[ppid]; !ok || !r.mayEnd(pid, c) {
					continue
				}
				n := len(fds)
				take(pid, func() bool { return parentOf(pid) == ppid })
				grown = grown || len(fds) > n
			}
		}
		if len(fds) == before || preview {
			break
		}
	}
	if _, ok := fds[int(root.pid)]; !ok {
		a.Kind, a.Err = "kill", "the process had already ended"
		return a
	}
	pids := make([]int, 0, len(fds))
	for pid := range fds {
		if pid != int(root.pid) {
			pids = append(pids, pid)
		}
	}
	slices.Sort(pids)
	for _, pid := range pids {
		comm, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
		a.With = append(a.With, fmt.Sprintf("%s(%d)", strings.TrimSpace(string(comm)), pid))
	}
	if preview {
		return a
	}
	a.Kind = "kill"
	var errs []error
	for pid, fd := range fds {
		if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, fmt.Errorf("process %d: %w", pid, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		a.Err = err.Error()
	}
	return a
}

// maxTree bounds how many processes are ended together.
const maxTree = 512

// mayEnd reports whether a process can be ended along with what started it.
func (r *Responder) mayEnd(pid int, c *event.Containment) bool {
	if pid <= 1 || pid == r.self || r.ancestors[pid] || spared(uint32(pid)) != "" {
		return false
	}
	exe, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	return !r.excluded(strings.TrimSuffix(exe, " (deleted)"), c)
}

// parentOfAll returns the parent of every process.
func parentOfAll() map[int]int {
	out := map[int]int{}
	d, err := os.Open("/proc")
	if err != nil {
		return out
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	for _, n := range names {
		if pid, err := strconv.Atoi(n); err == nil {
			if p := parentOf(pid); p > 0 {
				out[pid] = p
			}
		}
	}
	return out
}
