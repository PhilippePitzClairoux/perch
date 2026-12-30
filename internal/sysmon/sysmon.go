// Package sysmon takes point-in-time snapshots of the host's processes and
// network connections by reading /proc, for the timeline web GUI's process-tree
// (htop-like) and connections (netstat-like) views. It is read-only and holds
// no state between calls.
package sysmon

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/perch/perch/internal/users"
)

// clkTck is the kernel's clock ticks per second. 100 on essentially every
// Linux/x86_64 build; used to convert jiffies to seconds.
const clkTck = 100

// Process is a snapshot of one process.
type Process struct {
	PID     int       `json:"pid"`
	PPID    int       `json:"ppid"`
	UID     int       `json:"uid"`
	User    string    `json:"user"`
	Comm    string    `json:"comm"`
	State   string    `json:"state"`
	Threads int       `json:"threads"`
	RSSKB   int64     `json:"rss_kb"`
	CPUSec  float64   `json:"cpu_sec"`
	Start   time.Time `json:"start"`
	Cmdline string    `json:"cmdline"`
}

var pageKB = int64(os.Getpagesize()) / 1024

// Processes returns every process visible in /proc (the monitor's PID
// namespace), unsorted. Processes that vanish mid-scan are skipped.
func Processes() []Process {
	boot := bootTime()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := make([]Process, 0, len(ents))
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // not a pid directory
		}
		if p, ok := readProcess(pid, boot); ok {
			out = append(out, p)
		}
	}
	return out
}

func readProcess(pid int, boot time.Time) (Process, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	statb, err := os.ReadFile(base + "/stat")
	if err != nil {
		return Process{}, false
	}
	p := Process{PID: pid, UID: -1}

	// /proc/<pid>/stat: "pid (comm) state ppid ...". comm may contain spaces
	// and parentheses, so split on the last ')'.
	s := string(statb)
	open := strings.IndexByte(s, '(')
	close := strings.LastIndexByte(s, ')')
	if open < 0 || close < 0 || close < open {
		return Process{}, false
	}
	p.Comm = s[open+1 : close]
	fields := strings.Fields(s[close+1:])
	// fields[0]=state, [1]=ppid ... stat field N is fields[N-3] here.
	if len(fields) < 20 {
		return Process{}, false
	}
	p.State = stateName(fields[0])
	p.PPID, _ = strconv.Atoi(fields[1])
	utime, _ := strconv.ParseInt(fields[11], 10, 64) // field 14
	stime, _ := strconv.ParseInt(fields[12], 10, 64) // field 15
	p.CPUSec = float64(utime+stime) / clkTck
	p.Threads, _ = strconv.Atoi(fields[17])              // field 20
	starttime, _ := strconv.ParseInt(fields[19], 10, 64) // field 22
	if !boot.IsZero() {
		p.Start = boot.Add(time.Duration(starttime/clkTck) * time.Second)
	}

	// Resident set size from statm (field 2 = resident pages).
	if mb, err := os.ReadFile(base + "/statm"); err == nil {
		if f := strings.Fields(string(mb)); len(f) >= 2 {
			if pages, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				p.RSSKB = pages * pageKB
			}
		}
	}

	// UID from status (Uid: real effective ...).
	if sb, err := os.ReadFile(base + "/status"); err == nil {
		for _, line := range strings.Split(string(sb), "\n") {
			if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
				if f := strings.Fields(rest); len(f) > 0 {
					p.UID, _ = strconv.Atoi(f[0])
				}
				break
			}
		}
	}
	if p.UID >= 0 {
		p.User = users.Name(uint32(p.UID))
	}

	// Full command line (NUL-separated argv); fall back to [comm].
	if cb, err := os.ReadFile(base + "/cmdline"); err == nil && len(cb) > 0 {
		p.Cmdline = strings.TrimRight(strings.ReplaceAll(string(cb), "\x00", " "), " ")
	}
	if p.Cmdline == "" {
		p.Cmdline = "[" + p.Comm + "]"
	}
	return p, true
}

func stateName(s string) string {
	if s == "" {
		return "?"
	}
	switch s[0] {
	case 'R':
		return "running"
	case 'S':
		return "sleeping"
	case 'D':
		return "disk-sleep"
	case 'Z':
		return "zombie"
	case 'T':
		return "stopped"
	case 't':
		return "tracing-stop"
	case 'I':
		return "idle"
	case 'X', 'x':
		return "dead"
	}
	return string(s[0])
}

func bootTime() time.Time {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "btime "); ok {
			if sec, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil {
				return time.Unix(sec, 0)
			}
		}
	}
	return time.Time{}
}

// socketOwners scans /proc/<pid>/fd and returns socket-inode -> owning process.
func socketOwners() map[uint64]Owner {
	owners := map[uint64]Owner{}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fdDir := "/proc/" + e.Name() + "/fd"
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var comm string
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			rest, ok := strings.CutPrefix(link, "socket:[")
			if !ok {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(rest, "]"), 10, 64)
			if err != nil {
				continue
			}
			if comm == "" {
				cb, _ := os.ReadFile("/proc/" + e.Name() + "/comm")
				comm = strings.TrimSpace(string(cb))
			}
			// First writer wins; multiple pids can share a socket (fork). But
			// systemd only opens sockets for the services it starts.
			if o, seen := owners[ino]; !seen || o.Comm == "systemd" {
				owners[ino] = Owner{PID: pid, Comm: comm}
			}
		}
	}
	return owners
}

// Owner identifies the process that holds a socket.
type Owner struct {
	PID  int
	Comm string
}
