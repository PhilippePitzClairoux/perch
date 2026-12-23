package probe

import (
	"slices"

	"github.com/cilium/ebpf"
)

// StatPrograms returns the kernel ids of every program that can run, for
// measuring them: the attached ones and, with dns, those for getaddrinfo, which
// HookLibc attaches to each C library.
func (p *Probe) StatPrograms(dns bool) []ebpf.ProgramID {
	ids := p.ProgramIDs()
	if dns {
		for _, prog := range []*ebpf.Program{p.objs.GetaddrinfoEnter, p.objs.GetaddrinfoExit} {
			if info, err := prog.Info(); err == nil {
				if id, ok := info.ID(); ok {
					ids = append(ids, id)
				}
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Ring returns how many bytes of the ring buffer are in use, and its size. It
// must not be called after Close.
func (p *Probe) Ring() (used, size int) { return p.reader.AvailableBytes(), p.reader.BufferSize() }

// kernelName is a program name as the kernel keeps it.
func kernelName(s string) string { return s[:min(len(s), 15)] }

// Sections maps the name that the kernel has for each program to its full name
// and the section that says what it is attached to, such as tp_btf/sys_enter.
func Sections() map[string][2]string {
	out := map[string][2]string{}
	for _, load := range []func() (*ebpf.CollectionSpec, error){loadPerch, loadEnforce} {
		spec, err := load()
		if err != nil {
			continue
		}
		for name, prog := range spec.Programs {
			at := prog.SectionName
			if at == "uprobe" || at == "uretprobe" {
				at += "/getaddrinfo" // chosen when attaching, see HookLibc
			}
			out[kernelName(name)] = [2]string{name, at}
		}
	}
	return out
}
