package apps

import (
	"cmp"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/sysmon"
)

// Process is a program that accepts connections.
type Process struct {
	PID       int
	UID       int
	Exe       string
	Args      []string
	Dir       string // working directory
	Unit      string // systemd unit, if it has one
	Session   bool   // it belongs to a user who is signed in, not to the system
	Container *event.Containment
	Ports     []int
	Public    bool // reachable from other computers, as far as the program is concerned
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
	Ports      []int       `json:"ports"`
	Public     bool        `json:"public"`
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

// listening returns the programs that accept TCP connections. Those in
// containers are asked for through pids, since their ports are not in the list
// of the host.
func listening(container func(pid uint32) *event.Containment) []Process {
	byPID := map[int]*Process{}
	seen := map[string]bool{} // network namespaces
	add := func(conns []sysmon.Conn) {
		for _, c := range conns {
			host, port, err := net.SplitHostPort(c.Local)
			if err != nil || c.State != "LISTEN" || c.PID == 0 {
				continue
			}
			p := byPID[c.PID]
			if p == nil {
				if p = readProcess(c.PID); p == nil {
					continue
				}
				p.Container = container(uint32(c.PID))
				byPID[c.PID] = p
			}
			if n, _ := strconv.Atoi(port); !slices.Contains(p.Ports, n) {
				p.Ports = append(p.Ports, n)
			}
			if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
				p.Public = true
			}
		}
	}
	own, _ := os.Readlink("/proc/self/ns/net")
	seen[own] = true
	add(sysmon.Connections())
	for _, s := range sysmon.Namespaces(func(ns string) bool { return !seen[ns] }) {
		add(s)
	}
	out := make([]Process, 0, len(byPID))
	for _, p := range byPID {
		slices.Sort(p.Ports)
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b Process) int { return cmp.Compare(a.PID, b.PID) })
	return out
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

// app describes the application of p, or returns nil if it is not one to list.
func (f *finder) app(p *Process) *App {
	command := strings.Join(p.Args, " ")
	a := &App{Kind: KindAsk, Unit: p.Unit, Program: p.Exe, Command: command, PIDs: []int{p.PID}, Ports: p.Ports, Public: p.Public}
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
	// Programs that a user opened listen for each other all the time.
	if p.Unit == "" && p.Container == nil && (p.Session && a.Definition == "" && installed(p.Exe) || a.Kind == KindAsk && !p.Public) {
		return nil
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
