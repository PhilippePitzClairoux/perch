// Package hostwatch looks at the state of the host at intervals, for attacks
// that no single event shows: a new USB device, a router that suddenly has
// another hardware address, a process that renamed itself.
package hostwatch

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/proc"
)

const (
	quick = 5 * time.Second // devices and network
	slow  = time.Minute     // everything per process

	busyShare = 0.8 // of one processor
	busyFor   = 10 * time.Minute

	uploadWindow = 10 * time.Minute
	uploadBytes  = 1 << 30
	uploadRatio  = 5 // times what came in
	uploadRepeat = time.Hour

	synCookies = 100 // per check
)

// Raise reports a finding about process pid, or about the host if pid is 0.
type Raise func(m detect.Meta, f *detect.Finding, pid uint32)

// Monitor holds what the previous checks saw.
type Monitor struct {
	procs *proc.Table
	raise Raise
	skip  func(p proc.Process) bool

	root string // "" outside tests

	usb      map[string]bool
	gateways map[string]gateway // by interface
	compared map[string]bool    // interfaces whose router was compared with earlier runs
	cookies  int64
	busy     map[uint32]*usage
	library  map[string]bool // reported "pid|path"
	traffic  []sample
	uploaded time.Time

	past memory
}

type gateway struct {
	addr netip.Addr
	mac  string
}

type usage struct {
	start string // start time of the process, against reused PIDs
	since time.Time
	first float64 // CPU seconds at since
	last  float64
	at    time.Time
	fired bool
}

type sample struct {
	at     time.Time
	tx, rx int64
}

// New returns a monitor. Processes for which skip returns true are ignored.
func New(procs *proc.Table, skip func(proc.Process) bool, raise Raise) *Monitor {
	return &Monitor{procs: procs, raise: raise, skip: skip, busy: map[uint32]*usage{},
		gateways: map[string]gateway{}, compared: map[string]bool{}, library: map[string]bool{}, cookies: -1}
}

func (m *Monitor) path(p string) string { return m.root + p }

// Run checks until ctx is done.
func (m *Monitor) Run(ctx context.Context) {
	m.Quick(time.Now())
	m.Slow(time.Now())
	q, s := time.NewTicker(quick), time.NewTicker(slow)
	defer q.Stop()
	defer s.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-q.C:
			m.Quick(now)
		case now := <-s.C:
			m.Slow(now)
		}
	}
}

// Quick checks devices and the network. The first call only takes notes.
func (m *Monitor) Quick(now time.Time) {
	m.checkUSB()
	m.checkGateway()
	m.checkSYNFlood()
	m.checkTraffic(now)
}

// --------------------------------------------------------------------- USB

func (m *Monitor) read(path string) string {
	b, _ := os.ReadFile(m.path(path))
	return strings.TrimSpace(string(b))
}

// remoteKVM matches devices that give someone else screen and keyboard.
var remoteKVM = regexp.MustCompile(`(?i)pi-?kvm|tiny-?pilot|jet-?kvm|nano-?kvm|openterface|gl-?kvm`)

func (m *Monitor) checkUSB() {
	const dir = "/sys/bus/usb/devices"
	ents, err := os.ReadDir(m.path(dir))
	if err != nil {
		return
	}
	first := m.usb == nil
	compare := first && m.past.restored()
	now := map[string]bool{}
	for _, e := range ents {
		base := filepath.Join(dir, e.Name())
		vendor := m.read(base + "/idVendor")
		if vendor == "" || strings.HasPrefix(e.Name(), "usb") { // an interface, or a root hub
			continue
		}
		id := e.Name() + "|" + vendor + ":" + m.read(base+"/idProduct") + "|" + m.read(base+"/devnum")
		now[id] = true
		seen := m.past.note(kindUSB, vendor+":"+m.read(base+"/idProduct")+"|"+m.read(base+"/serial"))
		if m.usb[id] || first && (seen || !compare) {
			continue
		}
		name := strings.TrimSpace(m.read(base+"/manufacturer") + " " + m.read(base+"/product"))
		if name == "" {
			name = "unnamed device"
		}
		var kinds, techniques []string
		sev := detect.SevLow
		intfs, _ := filepath.Glob(m.path(base) + "/" + e.Name() + ":*")
		for _, i := range intfs {
			i = strings.TrimPrefix(i, m.root)
			kind, technique := "", ""
			switch m.read(i + "/bInterfaceClass") {
			case "03":
				if m.read(i+"/bInterfaceProtocol") != "01" {
					continue
				}
				kind, technique = "keyboard", "T1674"
				sev = max(sev, detect.SevMedium)
			case "08":
				kind, technique = "storage", "T1052.001"
			case "02", "0a", "e0":
				kind = "network or modem"
			}
			if kind != "" && !slices.Contains(kinds, kind) {
				kinds = append(kinds, kind)
			}
			if technique != "" && !slices.Contains(techniques, technique) {
				techniques = append(techniques, technique)
			}
		}
		if remoteKVM.MatchString(name) {
			sev, techniques = detect.SevHigh, append(techniques, "T1219.003")
			kinds = append(kinds, "remote control")
		}
		msg := fmt.Sprintf("%s (%s:%s) was plugged in", name, vendor, m.read(base+"/idProduct"))
		if first {
			msg += " while perch was not running"
		}
		if len(kinds) > 0 {
			msg += " and works as: " + strings.Join(kinds, ", ")
		}
		m.raise(MetaUSB, &detect.Finding{Message: msg, Key: id, Severity: sev, MITRE: append([]string{"T1200"}, techniques...),
			Details: map[string]any{"serial": m.read(base + "/serial")}}, 0)
	}
	m.usb = now
}

// ----------------------------------------------------------------- network

func (m *Monitor) checkGateway() {
	arp := map[string]string{} // "address|interface" -> MAC
	m.table("/proc/net/arp", func(f []string) {
		if len(f) >= 6 && f[3] != "00:00:00:00:00:00" {
			arp[f[0]+"|"+f[5]] = f[3]
		}
	})
	m.table("/proc/net/route", func(f []string) {
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			return
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			return
		}
		var a [4]byte
		binary.NativeEndian.PutUint32(a[:], binary.BigEndian.Uint32(b))
		gw := gateway{addr: netip.AddrFrom4(a)}
		if gw.addr.IsUnspecified() {
			return // a tunnel
		}
		gw.mac = arp[gw.addr.String()+"|"+f[0]]
		old, known := m.gateways[f[0]]
		switch {
		case !known:
			m.compareRouter(f[0], gw)
		case old.addr != gw.addr:
			m.compared[f[0]] = true
			m.raise(MetaGateway, &detect.Finding{Key: f[0] + "|" + gw.addr.String(),
				Message: fmt.Sprintf("%s now sends its traffic through %s, before it was %s", f[0], gw.addr, old.addr)}, 0)
		case gw.mac == "":
			gw.mac = old.mac // not in use at the moment
		case old.mac == "":
			m.compareRouter(f[0], gw)
		case old.mac != gw.mac:
			m.raise(MetaGatewayMAC, &detect.Finding{Key: f[0] + "|" + gw.mac,
				Message: fmt.Sprintf("the router %s on %s changed from %s to %s", gw.addr, f[0], old.mac, gw.mac)}, 0)
		}
		m.gateways[f[0]] = gw
		m.past.note(kindRouter, f[0]+"|"+gw.addr.String())
		if gw.mac != "" {
			m.past.note(kindRouterMAC, f[0]+"|"+gw.addr.String()+"|"+gw.mac)
		}
	})
}

// compareRouter compares the first router seen on an interface with those of
// earlier runs. Its hardware address is often known only later; then this is
// called again.
func (m *Monitor) compareRouter(intf string, gw gateway) {
	if m.compared[intf] {
		return
	}
	was := m.past.under(kindRouter, intf+"|")
	if len(was) > 0 && !slices.Contains(was, gw.addr.String()) {
		m.compared[intf] = true
		m.raise(MetaGateway, &detect.Finding{Key: intf + "|" + gw.addr.String(),
			Message: fmt.Sprintf("%s sends its traffic through %s, which it never did when perch ran before", intf, gw.addr)}, 0)
		return
	}
	if gw.mac == "" {
		return
	}
	m.compared[intf] = true
	macs := m.past.under(kindRouterMAC, intf+"|"+gw.addr.String()+"|")
	if len(macs) > 0 && !slices.Contains(macs, gw.mac) {
		m.raise(MetaGatewayMAC, &detect.Finding{Key: intf + "|" + gw.mac,
			Message: fmt.Sprintf("the router %s on %s has the hardware address %s, which it never had when perch ran before", gw.addr, intf, gw.mac)}, 0)
	}
}

// table calls fn with the fields of each line of a file but the first.
func (m *Monitor) table(path string, fn func([]string)) {
	f, err := os.Open(m.path(path))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		fn(strings.Fields(sc.Text()))
	}
}

func (m *Monitor) checkSYNFlood() {
	b, err := os.ReadFile(m.path("/proc/net/netstat"))
	if err != nil {
		return
	}
	var names []string
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "TcpExt:" {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		i := slices.Index(names, "SyncookiesSent")
		if i < 0 || i >= len(f) {
			return
		}
		n, _ := strconv.ParseInt(f[i], 10, 64)
		if d := n - m.cookies; m.cookies >= 0 && d >= synCookies {
			m.raise(MetaSYNFlood, &detect.Finding{Key: "syn",
				Message: fmt.Sprintf("a full connection queue made the kernel fall back to SYN cookies %d times in %s", d, quick)}, 0)
		}
		m.cookies = n
		return
	}
}

// virtual matches interfaces whose traffic also passes another one.
var virtual = regexp.MustCompile(`^(lo|veth|docker|br-|virbr|vnet|tun|tap|wg|cni|flannel|cali|cilium|podman|lxc|bond|dummy|ifb)`)

func (m *Monitor) checkTraffic(now time.Time) {
	ents, err := os.ReadDir(m.path("/sys/class/net"))
	if err != nil {
		return
	}
	s := sample{at: now}
	for _, e := range ents {
		if virtual.MatchString(e.Name()) {
			continue
		}
		stat := "/sys/class/net/" + e.Name() + "/statistics/"
		tx, _ := strconv.ParseInt(m.read(stat+"tx_bytes"), 10, 64)
		rx, _ := strconv.ParseInt(m.read(stat+"rx_bytes"), 10, 64)
		s.tx, s.rx = s.tx+tx, s.rx+rx
	}
	if n := len(m.traffic); n > 0 && s.tx < m.traffic[n-1].tx {
		m.traffic = nil // an interface went away
	}
	m.traffic = append(m.traffic, s)
	for len(m.traffic) > 1 && now.Sub(m.traffic[0].at) > uploadWindow {
		m.traffic = m.traffic[1:]
	}
	tx, rx := s.tx-m.traffic[0].tx, s.rx-m.traffic[0].rx
	if tx < uploadBytes || tx < uploadRatio*rx || !m.uploaded.IsZero() && now.Sub(m.uploaded) < uploadRepeat {
		return
	}
	m.uploaded = now
	m.raise(MetaUpload, &detect.Finding{Key: "upload",
		Message: fmt.Sprintf("%.1f GiB were sent and only %.1f GiB received within %s", float64(tx)/(1<<30), float64(rx)/(1<<30), uploadWindow)}, 0)
}

// --------------------------------------------------------------- processes

// Slow checks every process.
func (m *Monitor) Slow(now time.Time) {
	ents, err := os.ReadDir(m.path("/proc"))
	if err != nil {
		return
	}
	alive := map[uint32]bool{}
	for _, e := range ents {
		n, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		pid := uint32(n)
		p, known := m.procs.Get(pid)
		if known && m.skip != nil && m.skip(p) {
			continue
		}
		link, err := os.Readlink(m.path("/proc/" + e.Name() + "/exe"))
		if err != nil {
			continue // a kernel thread, or gone
		}
		exe, deleted := proc.CutDeleted(link)
		alive[pid] = true
		if known {
			m.checkName(p, exe)
		}
		m.checkLibraries(pid, exe)
		m.checkCPU(pid, exe, deleted, now)
	}
	for pid := range m.busy {
		if !alive[pid] {
			delete(m.busy, pid)
		}
	}
	for k := range m.library {
		pid, _, _ := strings.Cut(k, "|")
		if n, _ := strconv.ParseUint(pid, 10, 32); !alive[uint32(n)] {
			delete(m.library, k)
		}
	}
}

// checkName compares what a process says it is with how it was started.
func (m *Monitor) checkName(p proc.Process, exe string) {
	if p.FromProc || len(p.Args) == 0 {
		return // how it was started is not known
	}
	raw, err := os.ReadFile(m.path(fmt.Sprintf("/proc/%d/cmdline", p.PID)))
	if err != nil {
		return
	}
	now, _, _ := strings.Cut(string(raw), "\x00")
	if now == "" || now == p.Args[0] {
		return
	}
	image := filepath.Base(exe)
	if claimed, bad := detect.Impersonates(now, image); bad {
		m.raise(MetaRenamed, &detect.Finding{Key: strconv.Itoa(int(p.PID)),
			Message: fmt.Sprintf("%s(%d), started as %q, now calls itself %q", image, p.PID, p.Args[0], claimed)}, p.PID)
	}
}

var tempLibrary = regexp.MustCompile(`^/(tmp|var/tmp|dev/shm|run/shm)/`)

func (m *Monitor) checkLibraries(pid uint32, exe string) {
	f, err := os.Open(m.path(fmt.Sprintf("/proc/%d/maps", pid)))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, '/')
		if i < 0 || !tempLibrary.MatchString(line[i:]) {
			continue
		}
		if f := strings.Fields(line); len(f) < 6 || !strings.Contains(f[1], "x") {
			continue
		}
		lib, deleted := proc.CutDeleted(line[i:])
		key := fmt.Sprintf("%d|%s", pid, lib)
		if lib == exe || m.library[key] {
			continue // its own image is what EXEC_FROM_TMP is about
		}
		m.library[key] = true
		m.raise(MetaTempLibrary, &detect.Finding{Key: key, Deleted: deleted, Details: map[string]any{"library": lib},
			Message: fmt.Sprintf("%s(%d) runs code from %s", filepath.Base(exe), pid, lib)}, pid)
	}
}

func (m *Monitor) checkCPU(pid uint32, exe string, deleted bool, now time.Time) {
	b, err := os.ReadFile(m.path(fmt.Sprintf("/proc/%d/stat", pid)))
	if err != nil {
		return
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 20 {
		return
	}
	user, _ := strconv.ParseFloat(f[11], 64)
	sys, _ := strconv.ParseFloat(f[12], 64)
	cpu := (user + sys) / 100 // clock ticks
	u := m.busy[pid]
	if u == nil || u.start != f[19] {
		m.busy[pid] = &usage{start: f[19], since: now, first: cpu, last: cpu, at: now}
		return
	}
	d := now.Sub(u.at).Seconds()
	if d <= 0 {
		return
	}
	if (cpu-u.last)/d < busyShare {
		u.since, u.first = now, cpu
	}
	u.last, u.at = cpu, now
	if u.fired || now.Sub(u.since) < busyFor {
		return
	}
	u.fired = true
	sev := detect.SevLow
	if tempLibrary.MatchString(exe) || deleted || strings.Contains(exe, "/.") {
		sev = detect.SevHigh
	}
	m.raise(MetaCPU, &detect.Finding{Key: strconv.Itoa(int(pid)), Severity: sev, Deleted: deleted,
		Message: fmt.Sprintf("%s(%d) used %.1f processors for %s", filepath.Base(exe), pid,
			(cpu-u.first)/now.Sub(u.since).Seconds(), now.Sub(u.since).Round(time.Minute))}, pid)
}
