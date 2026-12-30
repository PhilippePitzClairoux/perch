package apps

import (
	"cmp"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/sysmon"
)

// Process is a program that waits for others at a socket.
type Process struct {
	PID       int
	UID       int
	Exe       string
	Args      []string
	Dir       string // working directory
	Unit      string // systemd unit, if it has one
	Session   bool   // it belongs to a user who is signed in, not to the system
	Container *event.Containment
	Sockets   []Socket
}

// App is an application.
type App struct {
	Key        string      `json:"key"` // stays the same when it is restarted
	Name       string      `json:"name"`
	Definition string      `json:"definition,omitempty"`
	Kind       string      `json:"kind"`           // web, service or ask
	Decided    bool        `json:"decided"`        // the kind is known, not a guess
	Unit       string      `json:"unit,omitempty"` // systemd unit
	Container  string      `json:"container,omitempty"`
	Program    string      `json:"program"`
	Command    string      `json:"command"`
	PIDs       []int       `json:"pids,omitempty"` // none if it is not running
	Sockets    []Socket    `json:"sockets"`
	Reach      string      `json:"reach"` // the farthest of the sockets
	First      time.Time   `json:"first"`
	Last       time.Time   `json:"last"`
	Folders    []Folder    `json:"folders"`
	Status     string      `json:"status"`
	Review     []*Question `json:"review,omitempty"`

	containerID string
}

// Folder is a folder that an application uses.
type Folder struct {
	Path   string `json:"path"`
	Source string `json:"source"` // how it was found
	Watch  bool   `json:"watch"`
	Note   string `json:"note,omitempty"`
}

// maxFolders is how many folders one application can have. What runs in a
// container is not to be trusted to name a sensible number.
const maxFolders = 32

// maxSockets is the same for sockets.
const maxSockets = 128

// From where a socket can be reached, as far as the program is concerned: a
// firewall is not considered.
const (
	ReachNetwork   = "network"   // other computers
	ReachContainer = "container" // this computer and other containers
	ReachComputer  = "computer"  // programs on this computer
	ReachFile      = "file"      // programs on this computer that may open the file
)

var reaches = []string{ReachNetwork, ReachContainer, ReachComputer, ReachFile}

// Socket is one that a program has bound, and at which it waits for others.
type Socket struct {
	Proto string `json:"proto"` // tcp, udp or unix
	// Address is empty for all addresses.
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty"`
	Path    string `json:"path,omitempty"` // of a Unix socket; @ stands for one without a file
	Reach   string `json:"reach"`
	// Publishes is the port of the container that is reached through this one.
	Publishes int `json:"publishes,omitempty"`
}

func socketOf(c sysmon.Conn, own bool) (Socket, bool) {
	if c.Proto == "unix" {
		return Socket{Proto: "unix", Path: c.Local, Reach: ReachFile}, true
	}
	ap, err := netip.ParseAddrPort(c.Local)
	if err != nil {
		return Socket{}, false
	}
	s := Socket{Proto: strings.TrimSuffix(c.Proto, "6"), Port: int(ap.Port())}
	s.Address, s.Reach = reach(ap.Addr().Unmap())
	if s.Reach == ReachNetwork && !own {
		s.Reach = ReachContainer
	}
	return s, true
}

func reach(ip netip.Addr) (address, reach string) {
	switch {
	case ip.IsUnspecified():
		return "", ReachNetwork
	case ip.IsLoopback():
		return ip.String(), ReachComputer
	}
	return ip.String(), ReachNetwork
}

// listening returns the programs that wait for others at a socket.
func listening(container func(pid uint32) *event.Containment) []Process {
	byPID := map[int]*Process{}
	at := map[netip.Addr][]*Process{} // those in containers, by address
	for _, ns := range sysmon.Bound() {
		var here []*Process
		for _, c := range ns.Conns {
			sock, ok := socketOf(c, ns.Own)
			if !ok || c.PID == 0 {
				continue
			}
			p := byPID[c.PID]
			if p == nil {
				if p = readProcess(c.PID); p == nil {
					continue
				}
				p.Container = container(uint32(c.PID))
				byPID[c.PID] = p
				here = append(here, p)
			}
			p.add(sock)
		}
		for _, a := range ns.Addrs {
			at[a] = append(at[a], here...)
		}
	}
	var out []Process
	for _, p := range byPID {
		if !publish(p, at) {
			out = append(out, *p)
		}
	}
	// Only now, since publish adds to others.
	for i := range out {
		out[i].Sockets = byPID[out[i].PID].Sockets
	}
	slices.SortFunc(out, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	return out
}

// Ports returns the ports of all programs that wait for others right now, by
// process. UDP ports that the kernel chose are left out: nearly always, those
// belong to a program that asked for something itself.
func Ports() map[uint32][]proc.Port {
	return portsOf(listening(func(uint32) *event.Containment { return nil }))
}

func portsOf(procs []Process) map[uint32][]proc.Port {
	out := map[uint32][]proc.Port{}
	for _, p := range procs {
		for _, s := range p.Sockets {
			if s.Proto == "unix" || s.Publishes != 0 || s.Proto == "udp" && s.Port >= firstEphemeral {
				continue
			}
			out[uint32(p.PID)] = append(out[uint32(p.PID)], proc.Port{Proto: s.Proto, Number: uint16(s.Port), Local: s.Reach == ReachComputer})
		}
	}
	return out
}

func (p *Process) add(s Socket) {
	if len(p.Sockets) < maxSockets && !slices.Contains(p.Sockets, s) {
		p.Sockets = append(p.Sockets, s)
	}
}

// publish reports whether p only passes on connections to a container, for
// which Docker starts a program per port. The port is then one of the
// container, so that it is clear which application can be reached.
func publish(p *Process, at map[netip.Addr][]*Process) bool {
	if p.Container != nil || path.Base(p.Exe) != "docker-proxy" || !installed(p.Exe) {
		return false
	}
	arg := func(name string) string {
		if i := slices.Index(p.Args, name); i >= 0 && i+1 < len(p.Args) {
			return p.Args[i+1]
		}
		return ""
	}
	ip, _ := netip.ParseAddr(arg("-container-ip"))
	port, _ := strconv.Atoi(arg("-container-port"))
	for _, to := range at[ip] {
		if to != p && slices.ContainsFunc(to.Sockets, func(s Socket) bool {
			return s.Proto == arg("-proto") && s.Port == port && s.Reach == ReachContainer
		}) {
			for _, s := range p.Sockets {
				if s.Proto != "unix" {
					s.Publishes = port
					to.add(s)
				}
			}
			return true
		}
	}
	return false
}

// ports returns the ports of a protocol, without those published elsewhere.
func ports(sockets []Socket, proto string) []int {
	out := []int{}
	for _, s := range sockets {
		if s.Proto == proto && s.Publishes == 0 && !slices.Contains(out, s.Port) {
			out = append(out, s.Port)
		}
	}
	slices.Sort(out)
	return out
}

// has reports whether there is a socket of a protocol, and one that is
// reachable from outside.
func has(sockets []Socket, proto string) (any, public bool) {
	for _, s := range sockets {
		if s.Proto == proto {
			any = true
			public = public || s.Reach == ReachNetwork || s.Reach == ReachContainer
		}
	}
	return any, public
}

// farthest returns from where an application can be reached at most.
func farthest(sockets []Socket) string {
	best := len(reaches) - 1
	for _, s := range sockets {
		if i := slices.Index(reaches, s.Reach); i >= 0 {
			best = min(best, i)
		}
	}
	return reaches[best]
}

func readProcess(pid int) *Process {
	base := "/proc/" + strconv.Itoa(pid) + "/"
	p := &Process{PID: pid}
	exe, err := os.Readlink(base + "exe")
	if err != nil {
		return nil
	}
	p.Exe = strings.TrimSuffix(exe, " (deleted)")
	p.Dir, _ = os.Readlink(base + "cwd")
	if b, err := os.ReadFile(base + "cmdline"); err == nil {
		p.Args = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	if b, err := os.ReadFile(base + "cgroup"); err == nil {
		p.Unit, p.Session = unitOf(string(b))
	}
	return p
}

// unitOf returns the systemd service in the content of a cgroup file, and
// whether it runs for a signed-in user.
func unitOf(cgroup string) (unit string, session bool) {
	for part := range strings.SplitSeq(strings.TrimSpace(cgroup), "/") {
		if part == "user.slice" {
			session = true
		}
		if strings.HasSuffix(part, ".service") && !strings.HasPrefix(part, "user@") {
			unit = part
		}
	}
	return unit, session
}

// finder looks for the applications of processes.
type finder struct {
	defs   []*Definition
	script func(exe string, args []string) []string
	// root is where the files of a process are.
	root func(p *Process) (fs.FS, func())
}

// rootOf returns the file system that p sees. Links of a container cannot lead
// out of it.
func rootOf(p *Process) (fs.FS, func()) {
	if p.Container == nil {
		return os.DirFS("/"), func() {}
	}
	r, err := os.OpenRoot("/proc/" + strconv.Itoa(p.PID) + "/root")
	if err != nil {
		return nil, func() {}
	}
	return r.FS(), func() { r.Close() }
}

// app describes the application of p.
func (f *finder) app(p *Process) *App {
	command := strings.Join(p.Args, " ")
	a := &App{Kind: KindAsk, Unit: p.Unit, Program: p.Exe, Command: command, PIDs: []int{p.PID}, Sockets: p.Sockets}
	name := path.Base(p.Exe)
	var sources []Source
	if i := slices.IndexFunc(f.defs, func(d *Definition) bool { return d.matches(name, command) }); i >= 0 {
		d := f.defs[i]
		a.Name, a.Definition, a.Kind, sources = d.Name, d.ID, d.Kind, d.Folders
	} else {
		a.Name = name
		sources = []Source{{WorkingDir: true}, {ProgramDir: true}}
		if installed(p.Exe) {
			a.Kind, sources = KindService, nil
		}
	}
	// Programs that a user opened listen for each other all the time, and those
	// that only talk over UDP are no web applications. No need to ask.
	tcp, public := has(p.Sockets, "tcp")
	unix, _ := has(p.Sockets, "unix")
	if a.Kind == KindAsk && (!tcp && (p.Session || !unix) || !public && p.Unit == "" && p.Container == nil) {
		a.Kind, sources = KindService, nil
	}
	a.Decided = a.Kind != KindAsk
	if a.Kind != KindService {
		f.folders(a, p, sources)
	}
	where := p.Unit
	if c := p.Container; c != nil {
		a.containerID = c.ID
		a.Container = cmp.Or(c.Name, c.Image, c.ID)
		where = "container " + a.Container
	} else if where == "" {
		where = p.Exe
		if s := f.scripts(p); len(s) > 0 {
			where = s[0]
		} else if a.Definition != "" {
			where = p.Dir
		}
	}
	a.Key = cmp.Or(a.Definition, a.Name) + " @ " + where
	return a
}

// installed reports whether a program is where packages put them.
func installed(exe string) bool {
	return slices.ContainsFunc([]string{"/usr/", "/bin/", "/sbin/", "/lib/", "/opt/", "/snap/", "/nix/store/"}, func(p string) bool {
		return strings.HasPrefix(exe, p) && !strings.HasPrefix(exe, "/usr/src/")
	})
}

// scripts returns the full names of the scripts that p may run, leaving out
// those of installed tools.
func (f *finder) scripts(p *Process) []string {
	var out []string
	if f.script == nil {
		return nil
	}
	for _, s := range f.script(p.Exe, p.Args) {
		if !path.IsAbs(s) {
			s = path.Join(p.Dir, s)
		}
		if path.IsAbs(s) && path.Ext(s) != "" && !InDependencies(s) && !installedScript(s) {
			out = append(out, path.Clean(s))
		}
	}
	return out
}

func installedScript(s string) bool {
	return strings.HasPrefix(s, "/usr/") && TooBroad(path.Dir(s))
}

func (f *finder) folders(a *App, p *Process, sources []Source) {
	fsys, done := f.root(p)
	defer done()
	add := func(dir, source string) {
		if !path.IsAbs(dir) {
			if source == "configuration" || p.Dir == "" { // relative to who knows what
				return
			}
			dir = path.Join(p.Dir, dir)
		}
		dir = path.Clean(dir)
		if fsys != nil { // a file, such as app.jar, or a link
			name := cmp.Or(strings.TrimPrefix(dir, "/"), ".")
			if st, err := fs.Stat(fsys, name); err == nil && !st.IsDir() {
				dir = path.Dir(dir)
			}
			if p.Container == nil {
				if real, err := filepath.EvalSymlinks(dir); err == nil {
					dir = real
				}
			}
		}
		if dir == "/" || len(dir) > 250 || strings.ContainsAny(dir, "$\x00") || len(a.Folders) >= maxFolders ||
			slices.ContainsFunc(a.Folders, func(f Folder) bool { return under(dir, f.Path) && (dir == f.Path || !TooBroad(f.Path)) }) {
			return
		}
		// The folder of a program or script is often in the working folder.
		a.Folders = slices.DeleteFunc(a.Folders, func(f Folder) bool { return under(f.Path, dir) && !TooBroad(dir) })
		a.Folders = append(a.Folders, Folder{Path: dir, Source: source})
	}
	for _, s := range sources {
		switch {
		case len(s.Config) > 0:
			for _, dir := range fromConfig(fsys, s) {
				add(dir, "configuration")
			}
		case s.re != nil:
			for _, m := range s.re.FindAllStringSubmatch(a.Command, maxFolders) {
				add(m[1], "command line")
			}
		case s.Script:
			for _, script := range f.scripts(p) {
				add(path.Dir(script), "script")
				break
			}
		case s.WorkingDir:
			if !InDependencies(p.Dir) && !systemDir(p.Dir) {
				add(p.Dir, "working folder")
			}
		case s.ProgramDir:
			if len(a.Folders) == 0 {
				add(path.Dir(p.Exe), "program")
			}
		}
		for _, dir := range s.Path {
			if fsys == nil {
				continue
			}
			if st, err := fs.Stat(fsys, strings.TrimPrefix(dir, "/")); err == nil && st.IsDir() {
				add(dir, "definition")
			}
		}
	}
}

// systemDir reports whether a program that works in dir was just not given a
// folder of its own.
func systemDir(dir string) bool {
	return !strings.HasPrefix(dir, "/home/") && dir != "/root" && TooBroad(dir)
}

func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

func fromConfig(fsys fs.FS, s Source) []string {
	if fsys == nil {
		return nil
	}
	var out []string
	for _, pattern := range s.Config {
		files, _ := fs.Glob(fsys, strings.TrimPrefix(pattern, "/"))
		for _, name := range files[:min(len(files), 200)] {
			for _, m := range findIn(fsys, name, s.re) {
				if !slices.Contains(out, m) {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

func findIn(fsys fs.FS, name string, re *regexp.Regexp) []string {
	// Opening a named pipe would wait for its other end.
	if st, err := fs.Stat(fsys, name); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 1<<20))
	var out []string
	for _, m := range re.FindAllSubmatch(b, maxFolders) {
		out = append(out, string(m[1]))
	}
	return out
}
