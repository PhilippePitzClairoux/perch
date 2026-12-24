package hostwatch

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/perch/perch/internal/state"
)

// reboot returns a monitor that has only what the old one saved.
func (h *host) reboot() *host {
	h.t.Helper()
	raw, err := json.Marshal(h.SaveState())
	if err != nil {
		h.t.Fatal(err)
	}
	n := newHost(h.t)
	n.root = h.root
	if err := n.LoadState(func(v any) error { return json.Unmarshal(raw, v) }, state.Gap{}); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func TestUSBWhileOff(t *testing.T) {
	h := newHost(t)
	h.put("/sys/bus/usb/devices/usb1/idVendor", "1d6b\n")
	h.Quick(time.Now()) // no devices at all
	h = h.reboot()
	h.usb("1-1", "Keyboard", "03", "01")
	h.Quick(time.Now())
	h.want("Keyboard (1d6b:0104) was plugged in while perch was not running and works as: keyboard")
	h.Quick(time.Now())
	h.want()
	h.put("/sys/bus/usb/devices/1-1/devnum", "3\n") // numbered anew at every boot
	h = h.reboot()
	h.Quick(time.Now())
	h.want()
	h.put("/sys/bus/usb/devices/1-1/serial", "other\n")
	h = h.reboot()
	h.Quick(time.Now())
	h.want("while perch was not running")
}

func TestRouterWhileOff(t *testing.T) {
	h := newHost(t)
	route := func(gw string) {
		h.put("/proc/net/route", "header\neth0\t00000000\t"+gw+"\t0003\t0\t0\t0\t00000000\n")
	}
	arp := func(ip, mac string) { h.put("/proc/net/arp", "header\n"+ip+" 0x1 0x2 "+mac+" * eth0\n") }
	const home, office = "0101A8C0", "0101000A"
	route(home)
	arp("192.168.1.1", "aa:aa:aa:aa:aa:aa")
	h.Quick(time.Now())
	h.want()

	h = h.reboot()
	h.put("/proc/net/arp", "header\n") // not asked for yet
	h.Quick(time.Now())
	h.want()
	arp("192.168.1.1", "aa:aa:aa:aa:aa:aa")
	h.Quick(time.Now())
	h.want()

	h = h.reboot()
	h.put("/proc/net/arp", "header\n")
	h.Quick(time.Now())
	arp("192.168.1.1", "bb:bb:bb:bb:bb:bb")
	h.Quick(time.Now())
	h.Quick(time.Now())
	h.want("GATEWAY_MAC_CHANGED 0 [] the router 192.168.1.1 on eth0 has the hardware address bb:bb:bb:bb:bb:bb")

	h = h.reboot()
	route(office)
	arp("10.0.1.1", "cc:cc:cc:cc:cc:cc")
	h.Quick(time.Now())
	h.want("DEFAULT_GATEWAY_CHANGED 0 [] eth0 sends its traffic through 10.0.1.1")

	// Both networks are known now.
	for _, n := range [][3]string{{home, "192.168.1.1", "bb:bb:bb:bb:bb:bb"}, {office, "10.0.1.1", "cc:cc:cc:cc:cc:cc"}} {
		h = h.reboot()
		route(n[0])
		arp(n[1], n[2])
		h.Quick(time.Now())
		h.want()
	}
}

func TestMemoryLimit(t *testing.T) {
	var m memory
	for i := range maxRemembered + 5 {
		m.note(kindUSB, fmt.Sprint(i))
	}
	if n := len(m.seen[kindUSB]); n != maxRemembered {
		t.Errorf("%d remembered", n)
	}
	if !m.note(kindUSB, fmt.Sprint(maxRemembered+4)) {
		t.Error("the newest was forgotten")
	}
}
