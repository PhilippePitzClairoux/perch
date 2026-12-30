package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"text/tabwriter"
	"time"

	"github.com/perch/perch/internal/network"
	"github.com/perch/perch/internal/version"
)

const networkUsage = `usage: perch network <command> [flags]

  create [-name N] [-listen :7118]   make this the main device of a new network
  invite [-address HOST]             print a code with which one device can join (main device)
  join CODE [-name N]                make this device a member
  status                             show the network and its devices
  remove NAME                        take a device out of the network (main device)
  leave                              leave the network, or end it on the main device

A running perch follows within seconds.
`

func deviceInfo() network.Info {
	host, _ := os.Hostname()
	kernel, _ := uname()
	return network.Info{Name: host, Version: version.Get().Version, Kernel: kernel, Time: time.Now()}
}

// ownAddress returns the address that other computers most likely reach this
// one at.
func ownAddress() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	// The address used for the way out. Connecting a UDP socket sends nothing.
	if c, err := net.Dial("udp", "192.0.2.1:9"); err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsLoopback() {
			return a.IP.String(), nil
		}
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr().String(), nil
		}
	}
	return "", errors.New("this computer has no network address; name one with -address")
}

func runNetwork(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, networkUsage)
		return errors.New("a command is needed")
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("network "+cmd, flag.ExitOnError)
	stateDir := fs.String("state-dir", "/var/lib/perch", "state directory")
	var name, listen, address *string
	switch cmd {
	case "create":
		name = fs.String("name", "", "name of this device (default: its host name)")
		listen = fs.String("listen", network.DefaultListen, "address and port for the other devices")
	case "join":
		name = fs.String("name", "", "name of this device (default: its host name)")
	case "invite":
		address = fs.String("address", "", "host name or address at which the others reach this device (default: found out)")
	case "status", "remove", "leave":
	case "help", "-h", "--help":
		fmt.Print(networkUsage)
		return nil
	default:
		fmt.Fprint(os.Stderr, networkUsage)
		return fmt.Errorf("unknown command %q", cmd)
	}
	// The code or name may come before the flags.
	var what string
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		what, args = args[0], args[1:]
	}
	fs.Parse(args)
	what = cmp.Or(what, fs.Arg(0))
	files, info := network.At(*stateDir), deviceInfo()
	if name != nil && *name != "" {
		info.Name = *name
	}

	switch cmd {
	case "create":
		if err := files.Create(info.Name, *listen); err != nil {
			return err
		}
		fmt.Printf("This is now the main device. The others connect to %s (TCP); allow that in the firewall.\nNext: sudo perch network invite\n", *listen)
	case "invite":
		host := *address
		if host == "" {
			var err error
			if host, err = ownAddress(); err != nil {
				return err
			}
		}
		code, until, err := files.Invite(host)
		if err != nil {
			return err
		}
		fmt.Printf("Run this on the other device before %s. It works once; anyone who has it can join.\n\n  sudo perch network join %s\n\n", until.Format("15:04"), code)
	case "join":
		code, err := network.ParseCode(what)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		main, err := files.Join(ctx, code, info)
		if err != nil {
			return fmt.Errorf("joining at %s: %w\nIs perch running there, is the port open in its firewall, and is the code less than 10 minutes old and unused?", code.Address, err)
		}
		fmt.Printf("Joined the network of %s. perch sends it the alerts, responses and incidents of this device, also those of the last 7 days.\n", main)
	case "status":
		c, last, err := network.Status(*stateDir)
		if err != nil {
			return err
		}
		switch c.Role {
		case "":
			fmt.Println("This device is in no network. See: perch network help")
		case network.RoleMember:
			fmt.Printf("%s is a member; the main device is %s at %s.\n", c.Name, c.Main.Name, c.Address)
		default:
			fmt.Printf("%s is the main device and listens on %s.\n\n", c.Name, c.Listen)
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "DEVICE\tID\tJOINED\tLAST HEARD OF")
			for _, d := range c.Devices {
				heard := "never"
				if at := last[d.ID]; !at.IsZero() {
					heard = at.Local().Format("2006-01-02 15:04")
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.Name, d.ID, d.Joined.Local().Format("2006-01-02 15:04"), heard)
			}
			return w.Flush()
		}
	case "remove":
		p, err := files.Remove(what)
		if err != nil {
			return err
		}
		fmt.Printf("%s is out of the network and refused from now on. What it sent is kept.\n", p.Name)
	case "leave":
		if err := files.Leave(); err != nil {
			return err
		}
		fmt.Println("This device is in no network any more. Remove it on the main device too: perch network remove NAME")
	}
	return nil
}
