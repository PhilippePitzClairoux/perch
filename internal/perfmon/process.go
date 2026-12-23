package perfmon

import (
	"bufio"
	"os"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Process is what the perch process uses. Sizes are in bytes.
type Process struct {
	CPU        float64 `json:"cpu"`     // percent of one core, over the last interval
	CPUTotal   float64 `json:"cpu_sec"` // seconds since the start
	Events     float64 `json:"events"`  // handled per second, over the last interval
	RSS        uint64  `json:"rss"`
	PeakRSS    uint64  `json:"peak_rss"`
	Swap       uint64  `json:"swap"`
	Heap       uint64  `json:"heap"` // live Go objects, and garbage not yet collected
	Threads    uint64  `json:"threads"`
	Goroutines uint64  `json:"goroutines"`
	GC         uint64  `json:"gc"` // collections since the start
	Files      int     `json:"files"`
	Read       uint64  `json:"read"` // from and to disk since the start
	Written    uint64  `json:"written"`
}

func readProcess() Process {
	st := numbers("/proc/self/status")
	disk := numbers("/proc/self/io")
	p := Process{
		CPUTotal: cpuTime().Seconds(),
		RSS:      st["VmRSS"] << 10, PeakRSS: st["VmHWM"] << 10, Swap: st["VmSwap"] << 10, Threads: st["Threads"],
		Read: disk["read_bytes"], Written: disk["write_bytes"],
	}
	if d, err := os.Open("/proc/self/fd"); err == nil {
		names, _ := d.Readdirnames(-1)
		d.Close()
		p.Files = max(0, len(names)-1) // without d itself
	}
	s := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	metrics.Read(s) // unlike ReadMemStats, this does not stop the program
	for i, to := range []*uint64{&p.Heap, &p.Goroutines, &p.GC} {
		if s[i].Value.Kind() == metrics.KindUint64 {
			*to = s[i].Value.Uint64()
		}
	}
	return p
}

// cpuTime is the CPU time the process has used, in user and kernel mode.
func cpuTime() time.Duration {
	var ru unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func machineMemory() uint64 { return numbers("/proc/meminfo")["MemTotal"] << 10 }

// numbers reads the lines "name: number" of a file in /proc.
func numbers(path string) map[string]uint64 {
	out := map[string]uint64{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	for sc := bufio.NewScanner(f); sc.Scan(); {
		name, rest, _ := strings.Cut(sc.Text(), ":")
		if v := strings.Fields(rest); len(v) > 0 {
			if n, err := strconv.ParseUint(v[0], 10, 64); err == nil {
				out[name] = n
			}
		}
	}
	return out
}
