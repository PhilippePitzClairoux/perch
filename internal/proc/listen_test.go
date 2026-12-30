package proc

import (
	"net/netip"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

func TestSetListening(t *testing.T) {
	tbl, t0 := NewTable(), time.Now()
	listen := func(pid uint32, port uint16, at time.Time) {
		tbl.Observe(&event.Net{Header: event.Header{PID: pid, Time: at}, Dir: event.NetListen, Src: netip.IPv4Unspecified(), SrcPort: port})
	}
	ports := func(pid uint32) int {
		p, _ := tbl.Get(pid)
		if p.Listening == nil {
			return 0
		}
		return len(p.Listening.Ports)
	}
	listen(1, 80, t0)
	listen(1, 443, t0)
	listen(1, 443, t0)
	listen(2, 80, t0)
	listen(3, 80, t0.Add(2*time.Second)) // while the ports were looked up
	if ports(1) != 2 {
		t.Errorf("%d ports", ports(1))
	}
	tbl.SetListening(map[uint32][]Port{1: {{"udp", 53, false}}, 9: {{"tcp", 1, false}}}, t0.Add(time.Second))
	if ports(1) != 1 || ports(2) != 0 || ports(3) != 1 {
		t.Errorf("ports %d %d %d", ports(1), ports(2), ports(3))
	}
}
