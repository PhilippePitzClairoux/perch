// Package localname gives the web console a name on this computer, by keeping
// one line in /etc/hosts.
package localname

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
)

// HostsFile is where the system looks names up before asking the network.
const HostsFile = "/etc/hosts"

// marker ends the line that perch wrote. Only that line is ever changed.
const marker = "# added by perch (setting gui-name)"

var label = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// Check tells whether name can be used.
func Check(name string) error {
	if len(name) > 253 {
		return fmt.Errorf("%q is too long", name)
	}
	for l := range strings.SplitSeq(name, ".") {
		if !label.MatchString(l) {
			return fmt.Errorf("%q is not a host name, such as perch.local", name)
		}
	}
	if net.ParseIP(name) != nil || strings.EqualFold(name, "localhost") {
		return fmt.Errorf("%q cannot be given to the console", name)
	}
	return nil
}

// Address returns the IP address at which this computer reaches a server bound
// to host, or nil if host is itself a name.
func Address(host string) net.IP {
	ip := net.ParseIP(host)
	if host == "" || strings.EqualFold(host, "localhost") || ip != nil && ip.IsUnspecified() {
		return net.IPv4(127, 0, 0, 1)
	}
	return ip
}

// Set makes name lead to ip in the hosts file, replacing the name set before.
// An empty name only removes that one. A name that somebody else gave to
// another address is left alone and is an error.
func Set(file, name string, ip net.IP) error {
	f, err := os.OpenFile(file, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	old, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	text, err := edit(old, name, ip)
	if err != nil || bytes.Equal(old, text) {
		return err
	}
	// Written in place, from the first difference: a new file in its stead would
	// lose its SELinux label, and cannot replace a mounted one.
	same := 0
	for same < len(old) && same < len(text) && old[same] == text[same] {
		same++
	}
	if _, err := f.WriteAt(text[same:], int64(same)); err != nil {
		return err
	}
	if len(text) < len(old) {
		return f.Truncate(int64(len(text)))
	}
	return nil
}

func edit(old []byte, name string, ip net.IP) ([]byte, error) {
	var out []byte
	found := false
	for line := range bytes.Lines(old) {
		entry, _, _ := strings.Cut(string(line), "#")
		fields := strings.Fields(entry)
		ours := strings.HasSuffix(strings.TrimSpace(string(line)), marker)
		has := false
		for i, f := range fields {
			has = has || i > 0 && name != "" && strings.EqualFold(f, name)
		}
		right := has && ip.Equal(net.ParseIP(fields[0]))
		if ours && (!right || found) {
			continue
		}
		if has && !right {
			return nil, fmt.Errorf("%s already leads to %s", name, fields[0])
		}
		found = found || right
		out = append(out, line...)
	}
	if name != "" && !found {
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		out = fmt.Appendf(out, "%s\t%s\t%s\n", ip, name, marker)
	}
	return out, nil
}
