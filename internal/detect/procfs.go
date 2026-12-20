package detect

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// sockInfo describes an inet socket found in /proc/<pid>/net/*.
type sockInfo struct {
	Inode  uint64
	Proto  string
	Local  netip.AddrPort
	Remote netip.AddrPort
}

func (s *sockInfo) String() string {
	return fmt.Sprintf("%s %s -> %s (inode %d)", s.Proto, s.Local, s.Remote, s.Inode)
}

// stdioSockets returns the inet sockets behind fd 0 and fd 1 of pid, or
// nil for an fd that is not an inet socket (unix sockets, pipes and ttys
// are ignored on purpose).
func stdioSockets(pid uint32) (in, out *sockInfo) {
	base := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	i0, ok0 := socketInode(base + "/fd/0")
	i1, ok1 := socketInode(base + "/fd/1")
	if !ok0 || !ok1 {
		return nil, nil
	}
	socks := inetSockets(base)
	return socks[i0], socks[i1]
}

func socketInode(fdPath string) (uint64, bool) {
	l, err := os.Readlink(fdPath)
	if err != nil || !strings.HasPrefix(l, "socket:[") {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]"), 10, 64)
	return n, err == nil
}

func inetSockets(procBase string) map[uint64]*sockInfo {
	res := map[uint64]*sockInfo{}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open(procBase + "/net/" + proto)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 10 {
				continue
			}
			inode, err := strconv.ParseUint(fs[9], 10, 64)
			if err != nil || inode == 0 {
				continue
			}
			res[inode] = &sockInfo{Inode: inode, Proto: proto, Local: parseProcAddr(fs[1]), Remote: parseProcAddr(fs[2])}
		}
		f.Close()
	}
	return res
}

// parseProcAddr parses "0100007F:0050" style addresses from /proc/net/*.
// Addresses are stored as host-endian (little endian on x86) 32-bit words.
func parseProcAddr(s string) netip.AddrPort {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}
	}
	port, _ := strconv.ParseUint(p, 16, 16)
	raw, err := hex.DecodeString(h)
	if err != nil {
		return netip.AddrPort{}
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	var a netip.Addr
	switch len(raw) {
	case 4:
		a = netip.AddrFrom4([4]byte(raw))
	case 16:
		a = netip.AddrFrom16([16]byte(raw)).Unmap()
	default:
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(a, uint16(port))
}

func readExe(pid uint32) string {
	l, _ := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
	return l
}
