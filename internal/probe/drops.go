package probe

import "github.com/cilium/ebpf"

// sumPerCPU reads slot 0 of a per-CPU __u64 array and returns the sum across
// CPUs. It is how the BPF ringbuf_drops counter is read.
func sumPerCPU(m *ebpf.Map) uint64 {
	if m == nil {
		return 0
	}
	var vals []uint64
	if err := m.Lookup(uint32(0), &vals); err != nil {
		return 0
	}
	var total uint64
	for _, v := range vals {
		total += v
	}
	return total
}

// Drops returns the cumulative number of telemetry events the kernel could
// not deliver because the main ring buffer was full.
func (p *Probe) Drops() uint64 { return sumPerCPU(p.objs.RingbufDrops) }

// Drops returns the cumulative number of enforcement events the kernel could
// not deliver because the enforce ring buffer was full.
func (e *Enforcer) Drops() uint64 { return sumPerCPU(e.objs.RingbufDrops) }
