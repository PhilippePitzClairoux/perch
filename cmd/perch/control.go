package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/proc"
)

const defaultControlSocket = "/run/perch.sock"

// control listens on a root-only unix socket for commands. With -protect,
// signals to the monitor are denied by the LSM, so "perch stop" (or
// the service manager, pid 1) is the way to stop it. Every request is
// reported with the caller's credentials.
type control struct {
	ln   *net.UnixListener
	path string
}

type controlReq struct {
	cmd       string
	pid, uid  int32
	exe, comm string
	reply     func(string)
}

func listenControl(path string) (*control, error) {
	os.Remove(path)
	old := unix.Umask(0o077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	unix.Umask(old)
	if err != nil {
		return nil, err
	}
	return &control{ln: ln, path: path}, nil
}

func (c *control) serve(out chan<- controlReq) {
	for {
		conn, err := c.ln.AcceptUnix()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			req := controlReq{pid: -1, uid: -1}
			if raw, err := conn.SyscallConn(); err == nil {
				raw.Control(func(fd uintptr) {
					if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
						req.pid, req.uid = cred.Pid, int32(cred.Uid)
					}
				})
			}
			if req.pid > 0 {
				req.exe, _ = proc.Image(uint32(req.pid))
				comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", req.pid))
				req.comm = strings.TrimSpace(string(comm))
			}
			if req.uid != 0 {
				fmt.Fprintln(conn, "error: permission denied")
				return
			}
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil && line == "" {
				return
			}
			req.cmd = strings.TrimSpace(line)
			done := make(chan string, 1)
			req.reply = func(s string) { done <- s }
			out <- req
			select {
			case s := <-done:
				fmt.Fprintln(conn, s)
			case <-time.After(4 * time.Second):
			}
		}()
	}
}

func (c *control) close() {
	c.ln.Close()
	os.Remove(c.path)
}

// runStop asks a running monitor to exit.
func runStop(args []string) error {
	fs := flag.NewFlagSet("stop", flag.ExitOnError)
	sock := fs.String("control", defaultControlSocket, "control socket of the running monitor")
	fs.Parse(args)
	conn, err := net.DialTimeout("unix", *sock, 3*time.Second)
	if err != nil {
		return fmt.Errorf("monitor not reachable: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintln(conn, "stop")
	resp, _ := bufio.NewReader(conn).ReadString('\n')
	resp = strings.TrimSpace(resp)
	if strings.HasPrefix(resp, "error") || resp == "" {
		return errors.New("monitor refused: " + resp)
	}
	fmt.Println(resp)
	return nil
}
