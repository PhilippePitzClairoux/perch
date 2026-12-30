package sysmon

import (
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/perch/perch/internal/users"
)

// Conn is a snapshot of one network connection or listening socket.
type Conn struct {
	Proto  string `json:"proto"` // tcp, tcp6, udp, udp6
	State  string `json:"state"` // ESTABLISHED, LISTEN, … ("" for udp)
	Local  string `json:"local"` // ip:port
	Remote string `json:"remote"`
	UID    int    `json:"uid"`
	User   string `json:"user"`
	Inode  uint64 `json:"inode"`
	PID    int    `json:"pid,omitempty"`
	Comm   string `json:"comm,omitempty"`
	// PeerPID/PeerComm identify the process on the other end when both ends of
	// the connection are visible in this namespace (e.g. a loopback pair), to
	// make inter-socket communication easy to trace.
	PeerPID  int    `json:"peer_pid,omitempty"`
	PeerComm string `json:"peer_comm,omitempty"`
}

// TCP connection states from the kernel (hex codes in /proc/net/tcp).
var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

// Connections returns all TCP/UDP sockets (v4 and v6), each mapped to its
// owning process where that can be resolved.
func Connections() []Conn {
	owners := socketOwners()
	var out []Conn
	out = append(out, parseNet("/proc/net/tcp", "tcp", true, owners)...)
	out = append(out, parseNet("/proc/net/tcp6", "tcp6", true, owners)...)
	out = append(out, parseNet("/proc/net/udp", "udp", false, owners)...)
	out = append(out, parseNet("/proc/net/udp6", "udp6", false, owners)...)
	pairPeers(out)
	return out
}

// maxNamespaces is how many network namespaces Bound looks into.
const maxNamespaces = 256

// Namespace has the sockets of a network namespace that wait for others: TCP
// and Unix sockets that accept connections, and UDP sockets without a fixed
// other end.
type Namespace struct {
	Own   bool         // the one perch runs in, normally that of the host
	Addrs []netip.Addr // its IPv4 addresses, unless it is the own one
	Conns []Conn       // those of Unix sockets have the Proto unix and a path as Local
}

// Bound returns the sockets that wait for others, by network namespace.
// Containers normally have one of their own.
func Bound() []Namespace {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	own, _ := os.Readlink("/proc/self/ns/net")
	owners := socketOwners()
	out := []Namespace{{Own: true, Conns: boundIn("/proc/self/net/", owners)}}
	seen := map[string]bool{own: true}
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		ns, err := os.Readlink("/proc/" + e.Name() + "/ns/net")
		if err != nil || seen[ns] || len(seen) > maxNamespaces {
			continue
		}
		seen[ns] = true
		dir := "/proc/" + e.Name() + "/net/"
		if conns := boundIn(dir, owners); len(conns) > 0 {
			trie, _ := os.ReadFile(dir + "fib_trie")
			out = append(out, Namespace{Addrs: localAddrs(string(trie)), Conns: conns})
		}
	}
	return out
}

func boundIn(dir string, owners map[uint64]Owner) []Conn {
	var out []Conn
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		tcp := strings.HasPrefix(proto, "tcp")
		for _, c := range parseNet(dir+proto, proto, tcp, owners) {
			if tcp && c.State == "LISTEN" || !tcp && strings.HasSuffix(c.Remote, ":0") {
				out = append(out, c)
			}
		}
	}
	b, _ := os.ReadFile(dir + "unix")
	return append(out, parseUnix(string(b), owners)...)
}

// parseUnix returns the sockets in /proc/net/unix that accept connections.
func parseUnix(s string, owners map[uint64]Owner) []Conn {
	const acceptsConnections = 1 << 16 // __SO_ACCEPTCON
	var out []Conn
	for line := range strings.Lines(s) {
		// Num RefCount Protocol Flags Type St Inode Path; the path may have spaces.
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&acceptsConnections == 0 {
			continue
		}
		ino, err := strconv.ParseUint(f[6], 10, 64)
		if err != nil {
			continue
		}
		c := Conn{Proto: "unix", State: "LISTEN", Local: strings.Join(f[7:], " "), UID: -1, Inode: ino}
		if o, ok := owners[ino]; ok {
			c.PID, c.Comm = o.PID, o.Comm
		}
		out = append(out, c)
	}
	return out
}

// localAddrs returns the addresses of a namespace, from /proc/net/fib_trie.
func localAddrs(trie string) []netip.Addr {
	var out []netip.Addr
	var last string
	for line := range strings.Lines(trie) {
		if _, a, ok := strings.Cut(line, "|-- "); ok {
			last = strings.TrimSpace(a)
		} else if strings.Contains(line, "/32 host LOCAL") {
			if a, err := netip.ParseAddr(last); err == nil && !a.IsLoopback() && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// pairPeers links the two ends of a connection when both are present in the
// snapshot (both endpoints in this namespace, e.g. a loopback pair). A socket
// A(local=L, remote=R) is the peer of a socket B(local=R, remote=L).
func pairPeers(conns []Conn) {
	type ref struct {
		pid  int
		comm string
	}
	byEndpoint := make(map[string]ref, len(conns))
	for _, c := range conns {
		if c.State == "LISTEN" || c.Local == "" || c.Remote == "" {
			continue
		}
		byEndpoint[c.base()+"|"+c.Local+"|"+c.Remote] = ref{c.PID, c.Comm}
	}
	for i := range conns {
		c := &conns[i]
		if c.State == "LISTEN" || c.Local == "" || c.Remote == "" {
			continue
		}
		if p, ok := byEndpoint[c.base()+"|"+c.Remote+"|"+c.Local]; ok {
			c.PeerPID, c.PeerComm = p.pid, p.comm
		}
	}
}

// base returns the transport name without the address-family suffix, so a
// tcp socket pairs with its tcp6-reported peer and vice versa.
func (c Conn) base() string { return strings.TrimSuffix(c.Proto, "6") }

func parseNet(path, proto string, tcp bool, owners map[uint64]Owner) []Conn {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(b), "\n")
	var out []Conn
	for i, line := range lines {
		if i == 0 { // header
			continue
		}
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		c := Conn{Proto: proto, UID: -1}
		c.Local = parseAddr(f[1])
		c.Remote = parseAddr(f[2])
		if tcp {
			c.State = tcpStates[strings.ToUpper(f[3])]
		}
		if uid, err := strconv.Atoi(f[7]); err == nil {
			c.UID = uid
			c.User = users.Name(uint32(uid))
		}
		if ino, err := strconv.ParseUint(f[9], 10, 64); err == nil {
			c.Inode = ino
			if o, ok := owners[ino]; ok {
				c.PID, c.Comm = o.PID, o.Comm
			}
		}
		out = append(out, c)
	}
	return out
}

// parseAddr decodes a "HEXADDR:HEXPORT" field from /proc/net/*. The address is
// 8 hex chars (IPv4) or 32 (IPv6), little-endian per 32-bit word.
func parseAddr(s string) string {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return s
	}
	p, err := strconv.ParseUint(port, 16, 32)
	if err != nil {
		return s
	}
	var ip netip.Addr
	switch len(host) {
	case 8:
		raw, err := hexToBytes(host)
		if err != nil {
			return s
		}
		ip = netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
	case 32:
		raw, err := hexToBytes(host)
		if err != nil {
			return s
		}
		var a [16]byte
		copy(a[:], raw)
		ip = netip.AddrFrom16(a)
	default:
		return s
	}
	return netip.AddrPortFrom(ip, uint16(p)).String()
}

// hexToBytes decodes the kernel's little-endian-per-word hex address into
// network-order bytes.
func hexToBytes(h string) ([]byte, error) {
	out := make([]byte, len(h)/2)
	for i := 0; i < len(h); i += 8 {
		word, err := strconv.ParseUint(h[i:i+8], 16, 32)
		if err != nil {
			return nil, err
		}
		// Each 32-bit word is stored host-endian (little on x86); emit it as
		// big-endian bytes so the result is in network order.
		binary.LittleEndian.PutUint32(out[i/2:], uint32(word))
	}
	return out, nil
}
