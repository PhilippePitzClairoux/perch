package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/probe"
	"github.com/perch/perch/internal/scan"
)

// checkStatus is the outcome of one preflight check.
type checkStatus int

const (
	ok checkStatus = iota
	warn
	fail
)

func (c checkStatus) label() string {
	switch c {
	case ok:
		return "ok"
	case warn:
		return "warn"
	default:
		return "FAIL"
	}
}

type check struct {
	name   string
	status checkStatus
	detail string
}

// runDoctor runs environment preflight checks and prints a readiness report.
// It exits non-zero if any check is a hard failure, so it is usable in scripts.
func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	fs.Parse(args)

	var checks []check
	add := func(name string, st checkStatus, detail string) {
		checks = append(checks, check{name, st, detail})
	}

	// Privileges: the monitor needs root (or CAP_BPF/CAP_SYS_ADMIN) to load BPF.
	if os.Geteuid() == 0 {
		add("privileges", ok, "running as root")
	} else {
		add("privileges", fail, "not root; 'perch run' needs root (or CAP_BPF/CAP_SYS_ADMIN) to load eBPF")
	}

	// Kernel version.
	if u, err := uname(); err == nil {
		add("kernel", ok, u)
	} else {
		add("kernel", warn, "could not read kernel version: "+err.Error())
	}

	// BPF LSM: active response (-protect/-respond block) needs "bpf" in the
	// kernel's active LSM list, enabled at boot via lsm=...,bpf.
	switch lsm, err := readTrim("/sys/kernel/security/lsm"); {
	case err != nil:
		add("bpf-lsm", warn, "cannot read active LSMs; blocking may fall back to kill-on-exec")
	case containsCSV(lsm, "bpf"):
		add("bpf-lsm", ok, "bpf LSM active ("+lsm+")")
	default:
		add("bpf-lsm", warn, "bpf LSM not active ("+lsm+"); boot with lsm=...,bpf for -protect and -respond block")
	}

	// inotify watch budget: not used by perch's sensors, but a low ceiling is a
	// common host symptom worth surfacing alongside the sensitive-path note.
	if v, err := readTrim("/proc/sys/fs/inotify/max_user_watches"); err == nil {
		add("inotify-watches", ok, v+" max_user_watches")
	}

	// Sensitive-path capacity: the kernel map that -paths/-write-paths and
	// file-rule paths fill. Overflowing it reports ENOSPC ("no space left on
	// device"), which is not a disk error — see the probe package.
	add("sensitive-paths", ok, fmt.Sprintf("kernel map holds up to %d path prefixes", probe.MaxSensitivePaths()))

	// YARA.
	if scan.YaraSupported {
		add("yara", ok, "compiled in")
	} else {
		add("yara", warn, "not compiled in (build the default target, or `make build`); YARA rules are ignored")
	}

	// tracefs/debugfs presence helps kprobe-based features.
	if _, err := os.Stat("/sys/kernel/tracing"); err == nil {
		add("tracefs", ok, "/sys/kernel/tracing present")
	} else if _, err := os.Stat("/sys/kernel/debug/tracing"); err == nil {
		add("tracefs", ok, "/sys/kernel/debug/tracing present")
	} else {
		add("tracefs", warn, "tracefs not found; some kprobe features may be unavailable")
	}

	// Print the report.
	worst := ok
	for _, c := range checks {
		fmt.Printf("[%-4s] %-16s %s\n", c.status.label(), c.name, c.detail)
		if c.status > worst {
			worst = c.status
		}
	}
	switch worst {
	case fail:
		fmt.Println("\nnot ready: resolve the FAIL item(s) above before running the monitor.")
		return fmt.Errorf("preflight failed")
	case warn:
		fmt.Println("\nready, with warnings: the monitor will run but some features may be limited.")
	default:
		fmt.Println("\nall checks passed.")
	}
	return nil
}

func uname() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return charsToString(u.Sysname[:]) + " " + charsToString(u.Release[:]) + " " + charsToString(u.Machine[:]), nil
}

func charsToString(c []byte) string {
	i := 0
	for i < len(c) && c[i] != 0 {
		i++
	}
	return string(c[:i])
}

func readTrim(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// containsCSV reports whether a comma-separated list contains v.
func containsCSV(list, v string) bool {
	for _, p := range strings.Split(list, ",") {
		if strings.TrimSpace(p) == v {
			return true
		}
	}
	return false
}
