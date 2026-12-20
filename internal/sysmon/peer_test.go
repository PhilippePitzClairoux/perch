package sysmon

import "testing"

func TestPairPeers(t *testing.T) {
	conns := []Conn{
		{Proto: "tcp", State: "ESTABLISHED", Local: "127.0.0.1:42420", Remote: "127.0.0.1:7117", PID: 500, Comm: "curl"},
		{Proto: "tcp", State: "ESTABLISHED", Local: "127.0.0.1:7117", Remote: "127.0.0.1:42420", PID: 600, Comm: "philonitor"},
		{Proto: "tcp", State: "LISTEN", Local: "127.0.0.1:7117", Remote: "0.0.0.0:0", PID: 600, Comm: "philonitor"},
		{Proto: "tcp", State: "ESTABLISHED", Local: "10.0.0.1:55000", Remote: "93.184.216.34:443", PID: 700, Comm: "wget"},
	}
	pairPeers(conns)
	if conns[0].PeerPID != 600 || conns[0].PeerComm != "philonitor" {
		t.Fatalf("curl peer = %d/%s", conns[0].PeerPID, conns[0].PeerComm)
	}
	if conns[1].PeerPID != 500 || conns[1].PeerComm != "curl" {
		t.Fatalf("philonitor peer = %d/%s", conns[1].PeerPID, conns[1].PeerComm)
	}
	if conns[2].PeerPID != 0 {
		t.Fatal("LISTEN socket must not be paired")
	}
	if conns[3].PeerPID != 0 {
		t.Fatal("remote-only connection has no local peer")
	}
}

func TestPairPeersAcrossFamily(t *testing.T) {
	// A tcp socket should pair with its tcp6-reported peer.
	conns := []Conn{
		{Proto: "tcp", State: "ESTABLISHED", Local: "127.0.0.1:1000", Remote: "127.0.0.1:2000", PID: 1, Comm: "a"},
		{Proto: "tcp6", State: "ESTABLISHED", Local: "127.0.0.1:2000", Remote: "127.0.0.1:1000", PID: 2, Comm: "b"},
	}
	pairPeers(conns)
	if conns[0].PeerPID != 2 || conns[1].PeerPID != 1 {
		t.Fatalf("cross-family pairing failed: %d %d", conns[0].PeerPID, conns[1].PeerPID)
	}
}
