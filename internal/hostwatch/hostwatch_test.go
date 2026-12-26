package hostwatch

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
)

type host struct {
	t *testing.T
	*Monitor
	got []string // "ID severity techniques message"
}

func newHost(t *testing.T) *host {
	h := &host{t: t}
	h.Monitor = New(proc.NewTable(), nil, func(m detect.Meta, f *detect.Finding, pid uint32) {
		h.got = append(h.got, fmt.Sprintf("%s %d %v %s", m.ID, pid, f.MITRE, f.Message))
	})
	h.root = t.TempDir()
	return h
}

func (h *host) put(path, content string) {
	h.t.Helper()
	p := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// want checks that exactly these alerts were raised since the last call.
func (h *host) want(parts ...string) {
	h.t.Helper()
	if len(h.got) != len(parts) {
		h.t.Errorf("alerts %q, want %q", h.got, parts)
	} else {
		for i, p := range parts {
			if !strings.Contains(h.got[i], p) {
				h.t.Errorf("alert %q, want %q", h.got[i], p)
			}
		}
	}
	h.got = nil
}

func (h *host) usb(name, product, class, protocol string) {
	d := "/sys/bus/usb/devices/" + name
	h.put(d+"/idVendor", "1d6b\n")
	h.put(d+"/idProduct", "0104\n")
	h.put(d+"/devnum", "7\n")
	h.put(d+"/product", product+"\n")
	i := "/sys/bus/usb/devices/" + name + "/" + name + ":1.0"
	h.put(i+"/bInterfaceClass", class+"\n")
	h.put(i+"/bInterfaceProtocol", protocol+"\n")
}

func TestUSB(t *testing.T) {
	h := newHost(t)
	h.usb("1-1", "Built-in keyboard", "03", "01")
	h.Quick(time.Now())
	h.want() // there from the start
	h.usb("1-2", "Stick", "08", "50")
	h.Quick(time.Now())
	h.want("USB_DEVICE_CONNECTED 0 [T1200 T1052.001] Stick (1d6b:0104) was plugged in and works as: storage")
	h.usb("1-3", "Rubber", "03", "01")
	h.usb("1-4", "PiKVM Composite", "03", "01")
	h.Quick(time.Now())
	h.want("[T1200 T1674] Rubber", "T1219.003] PiKVM")
	h.Quick(time.Now())
	h.want()
	os.RemoveAll(filepath.Join(h.root, "/sys/bus/usb/devices/1-2"))
	h.Quick(time.Now())
	h.usb("1-2", "Stick", "08", "50")
	h.Quick(time.Now())
	h.want("Stick")
}

func TestGateway(t *testing.T) {
	h := newHost(t)
	route := func(gw string) {
		h.put("/proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\teth0\n"+
			"eth0\t00000000\t"+gw+"\t0003\t0\t0\t0\t00000000\n")
	}
	arp := func(ip, mac string) {
		h.put("/proc/net/arp", "IP address HW type Flags HW address Mask Device\n"+ip+" 0x1 0x2 "+mac+" * eth0\n")
	}
	route("0101A8C0") // little endian, as on all supported machines
	arp("192.168.1.1", "aa:aa:aa:aa:aa:aa")
	h.Quick(time.Now())
	h.want()
	arp("192.168.1.7", "cc:cc:cc:cc:cc:cc") // the router's entry expired
	h.Quick(time.Now())
	h.want()
	arp("192.168.1.1", "bb:bb:bb:bb:bb:bb")
	h.Quick(time.Now())
	h.want("GATEWAY_MAC_CHANGED 0 [] the router 192.168.1.1 on eth0 changed from aa:aa:aa:aa:aa:aa to bb:bb:bb:bb:bb:bb")
	route("FE01A8C0")
	h.Quick(time.Now())
	h.want("DEFAULT_GATEWAY_CHANGED 0 [] eth0 now sends its traffic through 192.168.1.254")
}

func TestFloodAndUpload(t *testing.T) {
	h := newHost(t)
	now := time.Now()
	cookies := func(n int) {
		h.put("/proc/net/netstat", fmt.Sprintf("TcpExt: SyncookiesRecv SyncookiesSent\nTcpExt: 0 %d\nIpExt: A\nIpExt: 1\n", n))
	}
	traffic := func(dev string, tx, rx int64) {
		h.put("/sys/class/net/"+dev+"/statistics/tx_bytes", fmt.Sprint(tx))
		h.put("/sys/class/net/"+dev+"/statistics/rx_bytes", fmt.Sprint(rx))
	}
	cookies(5000)
	traffic("eth0", 1<<40, 0)
	h.Quick(now)
	h.want()
	cookies(5050)
	traffic("docker0", 1<<41, 0) // passes eth0 as well
	traffic("eth0", 1<<40+2<<30, 1<<30)
	h.Quick(now.Add(time.Minute))
	h.want()
	cookies(5200)
	h.Quick(now.Add(2 * time.Minute))
	h.want("SYN_FLOOD")
	traffic("eth0", 1<<40+9<<30, 1<<30)
	h.Quick(now.Add(3 * time.Minute))
	h.want("LARGE_UPLOAD")
}

func TestProcesses(t *testing.T) {
	h := newHost(t)
	now := time.Now()
	process := func(pid int, exe, cmdline, maps string, cpu int) {
		d := fmt.Sprintf("/proc/%d", pid)
		h.put(d+"/cmdline", cmdline)
		h.put(d+"/maps", maps)
		h.put(d+"/stat", fmt.Sprintf("%d (a b) S 1 1 1 0 0 0 0 0 0 0 %d 0 0 0 20 0 1 0 77 0 0", pid, cpu))
		os.Remove(h.root + d + "/exe")
		if err := os.Symlink(exe, h.root+d+"/exe"); err != nil {
			t.Fatal(err)
		}
	}
	started := func(pid uint32, exe string, args ...string) {
		h.procs.Observe(&event.Exec{Header: event.Header{Type: event.TypeExec, PID: pid, PPID: 1, Time: now}, Filename: exe, Args: args})
	}
	const lib = "7f00-7f01 r-xp 00000000 08:01 1 "
	started(10, "/home/a/miner", "./miner")
	process(10, "/home/a/miner", "[kworker/0:1]\x00", lib+"/home/a/miner\n", 0)
	started(11, "/usr/lib/postgresql/16/bin/postgres", "/usr/lib/postgresql/16/bin/postgres")
	process(11, "/usr/lib/postgresql/16/bin/postgres", "postgres: writer\x00", "", 0)
	process(12, "/usr/bin/java", "java\x00", "7f00-7f01 r--p 0 08:01 1 /tmp/a.so\n"+lib+"/tmp/jna 1.so (deleted)\n"+lib+"/tmp/jna 1.so (deleted)\n", 0)
	process(13, "/tmp/own (deleted)", "/tmp/own\x00", lib+"/tmp/own (deleted)\n", 0)
	h.Slow(now)
	h.want(`PROCESS_CHANGED_NAME 10 [] miner(10), started as "./miner", now calls itself "[kworker/0:1]"`,
		"LIBRARY_FROM_TEMP 12 [] java(12) runs code from /tmp/jna 1.so")

	h.procs.Update(10, func(p *proc.Process) { p.FromProc = true }) // how it was started is not known
	for i := 1; i <= 25; i++ {
		busy := i * 6000
		if i > 8 {
			busy -= 6000 // paused for a minute, so the count starts again
		}
		process(10, "/home/a/miner", "[kworker/0:1]\x00", "", busy)
		h.Slow(now.Add(time.Duration(i) * time.Minute))
		if i == 18 {
			h.want()
		}
	}
	h.want("SUSTAINED_CPU_USE 10 [] miner(10) used 1.0 processors for 10m0s")
}
