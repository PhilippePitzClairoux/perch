package sysmon

import (
	"fmt"
	"testing"
)

func TestParseUnix(t *testing.T) {
	got := parseUnix(`Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 10257 /run/my docker.sock
0000000000000000: 00000003 00000000 00000000 0001 03 10258 /run/docker.sock
0000000000000000: 00000002 00000000 00010000 0001 01 77 @abstract
0000000000000000: 00000002 00000000 00010000 0001 01 78
`, map[uint64]Owner{10257: {PID: 5, Comm: "dockerd"}})
	if len(got) != 2 || got[0].Local != "/run/my docker.sock" || got[0].PID != 5 || got[1].Local != "@abstract" || got[1].PID != 0 {
		t.Errorf("%+v", got)
	}
}

func TestLocalAddrs(t *testing.T) {
	got := localAddrs(`Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 172.17.0.2
        /32 host LOCAL
     |-- 172.17.255.255
        /32 link BROADCAST
`)
	if fmt.Sprint(got) != "[172.17.0.2]" {
		t.Errorf("%v", got)
	}
}
