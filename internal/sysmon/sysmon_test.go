package sysmon

import (
	"os"
	"testing"
)

func TestParseAddrV4(t *testing.T) {
	// 127.0.0.1:53  → kernel hex "0100007F:0035"
	if got := parseAddr("0100007F:0035"); got != "127.0.0.1:53" {
		t.Fatalf("v4: got %q", got)
	}
	// 0.0.0.0:22 (listen) → "00000000:0016"
	if got := parseAddr("00000000:0016"); got != "0.0.0.0:22" {
		t.Fatalf("v4 any: got %q", got)
	}
	// 192.168.1.10:443 → bytes 0A01A8C0 (LE per word), port 01BB
	if got := parseAddr("0A01A8C0:01BB"); got != "192.168.1.10:443" {
		t.Fatalf("v4 host: got %q", got)
	}
}

func TestParseAddrV6Loopback(t *testing.T) {
	// ::1 loopback, port 8080 (0x1F90). Kernel prints "00000000000000000000000001000000".
	got := parseAddr("00000000000000000000000001000000:1F90")
	if got != "[::1]:8080" {
		t.Fatalf("v6 loopback: got %q", got)
	}
}

func TestProcessesAndConnectionsRun(t *testing.T) {
	ps := Processes()
	if len(ps) == 0 {
		t.Fatal("expected at least one process")
	}
	// Our own pid must be present and well-formed.
	me := os.Getpid()
	var found bool
	for _, p := range ps {
		if p.PID == me {
			found = true
			if p.PPID <= 0 || p.Comm == "" || p.State == "" {
				t.Fatalf("self process malformed: %+v", p)
			}
		}
	}
	if !found {
		t.Fatalf("self pid %d not found in snapshot", me)
	}
	// Connections should at least parse without panicking; a sandbox may have
	// none, so only assert the fields are sane when present.
	for _, c := range Connections() {
		if c.Proto == "" || c.Local == "" {
			t.Fatalf("malformed connection: %+v", c)
		}
	}
}
