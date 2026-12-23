package perfmon

import (
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
)

// nameLen is how much of a name the kernel keeps.
const nameLen = 15

// bpfReader reads the programs and maps by ID, and closes them right after.
// Keeping one open would keep it loaded even after an attacker detached it, and
// so hide that from the integrity checks.
type bpfReader struct {
	hooks map[string]Hook
	at    time.Time
	prev  map[ebpf.ProgramID]runs
}

type runs struct {
	count uint64
	time  time.Duration
}

func (b *bpfReader) reset() { b.at, b.prev = time.Time{}, nil }

// read fills in out. It reports whether there was nothing to compare with.
func (b *bpfReader) read(ids []ebpf.ProgramID, now time.Time, out *BPF) (first bool) {
	out.Programs, out.Maps = []Program{}, []Map{}
	cur := make(map[ebpf.ProgramID]runs, len(ids))
	var mapIDs []ebpf.MapID
	secs := now.Sub(b.at).Seconds()
	first = b.prev == nil
	var cpu, count float64
	fail := func(err error) {
		if out.Error == "" {
			out.Error = err.Error()
		}
	}
	for _, id := range ids {
		p, r, maps, err := b.program(id)
		if errors.Is(err, os.ErrNotExist) {
			p = Program{ID: uint32(id), Name: "(no longer loaded)", Gone: true}
		} else if err != nil {
			fail(err)
			continue
		} else {
			cur[id] = r
			mapIDs = append(mapIDs, maps...)
		}
		if old, ok := b.prev[id]; ok && out.Timed && !p.Gone && secs > 0 {
			p.rate(old, r, secs)
			cpu += *p.CPU
			count += *p.Runs
		}
		out.Memory += p.Memory
		out.Programs = append(out.Programs, p)
	}
	if !first && out.Timed && len(cur) > 0 {
		out.CPU, out.Runs = &cpu, &count
	}
	b.prev, b.at = cur, now

	slices.Sort(mapIDs)
	for _, id := range slices.Compact(mapIDs) {
		m, err := readMap(id)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				fail(err)
			}
			continue
		}
		out.Memory += m.Memory
		// Each program has its own .rodata, so show them as one.
		if strings.HasPrefix(m.Name, ".") {
			if i := slices.IndexFunc(out.Maps, func(x Map) bool { return x.Name == m.Name }); i >= 0 {
				out.Maps[i].Memory += m.Memory
				out.Maps[i].Count++
				continue
			}
		}
		out.Maps = append(out.Maps, m)
	}
	return first
}

// rate compares two readings that are secs apart.
func (p *Program) rate(old, cur runs, secs float64) {
	var n, spent float64
	if cur.count >= old.count && cur.time >= old.time {
		n, spent = float64(cur.count-old.count), float64(cur.time-old.time)
	}
	perSec, cpu := n/secs, 100*spent/(secs*float64(time.Second))
	p.Runs, p.CPU = &perSec, &cpu
	if n > 0 {
		avg := spent / n
		p.AvgNS = &avg
	}
}

func (b *bpfReader) program(id ebpf.ProgramID) (Program, runs, []ebpf.MapID, error) {
	prog, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return Program{}, runs{}, nil, err
	}
	defer prog.Close()
	info, err := prog.Info()
	if err != nil {
		return Program{}, runs{}, nil, err
	}
	p := Program{ID: uint32(id), Name: info.Name, Type: info.Type.String()}
	// The name is cut short, or not if the program has type information.
	if h, ok := b.hooks[info.Name[:min(len(info.Name), nameLen)]]; ok {
		p.Name, p.Attach = h.Name, h.Attach
	}
	p.Memory, _ = info.Memlock()
	var r runs
	if st, err := prog.Stats(); err == nil {
		r, p.Missed = runs{st.RunCount, st.Runtime}, st.RecursionMisses
	}
	maps, _ := info.MapIDs()
	return p, r, maps, nil
}

func readMap(id ebpf.MapID) (Map, error) {
	m, err := ebpf.NewMapFromID(id)
	if err != nil {
		return Map{}, err
	}
	defer m.Close()
	info, err := m.Info()
	if err != nil {
		return Map{}, err
	}
	out := Map{ID: uint32(id), Name: info.Name, Type: info.Type.String(), MaxEntries: info.MaxEntries, Count: 1}
	out.Memory, _ = info.Memlock()
	return out, nil
}

// timedAnyway reports whether the administrator has the kernel time all programs.
func timedAnyway() bool {
	b, err := os.ReadFile("/proc/sys/kernel/bpf_stats_enabled")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}
