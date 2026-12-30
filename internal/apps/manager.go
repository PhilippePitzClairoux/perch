package apps

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/store"
)

// Whether the files of an application are scanned when they are written.
const (
	StatusWatched   = "watched"
	StatusPartly    = "partly watched"
	StatusUnwatched = "not watched"
	StatusNoNeed    = "no need" // it runs no code from its folders
)

// Question is something about an application that only the user knows.
type Question struct {
	Text    string   `json:"text"`
	Options []Answer `json:"options"`          // the best guess first
	Folder  bool     `json:"folder,omitempty"` // another folder can be named instead
}

// What an Answer settles.
const (
	AnswerKind    = "kind"    // Value is web or service
	AnswerWatch   = "watch"   // Value is a folder to watch
	AnswerUnwatch = "unwatch" // Value is a folder to leave alone
	AnswerAccept  = "accept"  // the new folders and ports are fine
	AnswerForget  = "forget"  // all answers so far
)

// Answer is a decision of the user about an application.
type Answer struct {
	Key   string `json:"key,omitempty"`
	What  string `json:"what"`
	Value string `json:"value,omitempty"`
	Label string `json:"label,omitempty"`
}

// record is what is kept about an application.
type record struct {
	App     App             `json:"app"` // as last seen
	First   time.Time       `json:"first"`
	Last    time.Time       `json:"last"`
	Kind    string          `json:"kind,omitempty"`    // as answered
	Folders map[string]bool `json:"folders,omitempty"` // as answered: watch it or not
	// Known are the folders and ports it is known to use.
	KnownFolders []string `json:"known_folders,omitempty"`
	KnownPorts   []int    `json:"known_ports,omitempty"` // TCP
	KnownUDP     []int    `json:"known_udp,omitempty"`
	// UDP is set once UDP ports are noted. Older versions did not look at them.
	UDP bool `json:"udp,omitempty"`
}

const (
	// settling is how long an application is new, and all it does is noted.
	settling = 24 * time.Hour
	// forgetAfter is how long an application that is gone is remembered.
	forgetAfter = 30 * 24 * time.Hour
	// firstEphemeral is the first port that the kernel hands out by itself.
	firstEphemeral = 32768
	maxApps        = 512
)

// Config configures a Manager.
type Config struct {
	Definitions []*Definition
	File        string // where answers and applications are kept
	// Container tells which container a process is in.
	Container func(pid uint32) *event.Containment
	// Script finds the script in a command line.
	Script func(exe string, args []string) []string
	// OnFolders is called with the folders to watch when they have changed.
	OnFolders func([]string)
	// OnPorts is called with the ports of all processes and when these were
	// looked up, each time (may be nil).
	OnPorts func(map[uint32][]proc.Port, time.Time)
}

// Manager keeps the list of applications.
type Manager struct {
	cfg    Config
	find   finder
	listen func() []Process // replaced in tests

	mu       sync.Mutex
	records  map[string]*record
	watched  map[string][]string // folders by container ID, "" for the host
	servers  map[uint32]bool     // processes of web applications
	told     []string
	fleeting map[string]bool // see lasting
	saved    time.Time
}

// New returns a manager that remembers what is in cfg.File.
func New(cfg Config) *Manager {
	if cfg.Container == nil {
		cfg.Container = func(uint32) *event.Containment { return nil }
	}
	m := &Manager{cfg: cfg, find: finder{defs: cfg.Definitions, script: cfg.Script, root: rootOf}, records: map[string]*record{}}
	m.listen = func() []Process { return listening(cfg.Container) }
	if cfg.File != "" {
		if _, err := store.ReadJSONGz(cfg.File, &m.records); err != nil && !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("list of applications", "err", err)
		}
		if m.records == nil {
			m.records = map[string]*record{}
		}
		for k, r := range m.records {
			if r == nil {
				delete(m.records, k)
				continue
			}
			r.App.PIDs = nil
		}
	}
	m.mu.Lock()
	m.settle()
	m.mu.Unlock()
	return m
}

// Run looks for applications every interval until ctx is done.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		m.Refresh(time.Now())
		select {
		case <-ctx.Done():
			m.mu.Lock()
			m.save()
			m.mu.Unlock()
			return
		case <-tick.C:
		}
	}
}

// Refresh looks at what is running now.
func (m *Manager) Refresh(now time.Time) {
	found := map[string]*App{}
	start := time.Now()
	procs := m.listen()
	if m.cfg.OnPorts != nil {
		m.cfg.OnPorts(portsOf(procs), start)
	}
	for _, p := range m.lasting(procs) {
		a := m.find.app(&p)
		if old := found[a.Key]; old != nil {
			old.merge(a)
		} else {
			found[a.Key] = a
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for key, r := range m.records {
		r.App.PIDs = nil
		answered := r.Kind != "" || len(r.Folders) > 0
		if now.Sub(r.Last) > forgetAfter && !answered && found[key] == nil {
			delete(m.records, key)
			changed = true
		}
	}
	for key, a := range found {
		r := m.records[key]
		if r == nil {
			if len(m.records) >= maxApps {
				continue
			}
			r = &record{First: now}
			m.records[key] = r
			changed = true
		}
		r.App, r.Last = *a, now
		if !r.UDP {
			_, _, udp := r.news()
			r.KnownUDP, r.UDP, changed = append(r.KnownUDP, udp...), true, true
		}
		if now.Sub(r.First) < settling {
			changed = r.accept() || changed
		}
	}
	m.settle()
	if changed || now.Sub(m.saved) > time.Hour {
		m.saved = now
		m.save()
	}
}

// lasting leaves out UDP sockets with a port that the kernel chose, unless they
// were there the last time too. Programs open one to ask for something, such as
// the address of a server, and close it again.
func (m *Manager) lasting(procs []Process) []Process {
	now, out := map[string]bool{}, procs[:0:0]
	for _, p := range procs {
		var keep []Socket
		for _, s := range p.Sockets {
			if s.Proto == "udp" && s.Port >= firstEphemeral && s.Publishes == 0 {
				id := fmt.Sprint(p.PID, s)
				if now[id] = true; !m.fleeting[id] {
					continue
				}
			}
			keep = append(keep, s)
		}
		if p.Sockets = keep; len(keep) > 0 {
			out = append(out, p)
		}
	}
	m.fleeting = now
	return out
}

func (a *App) merge(b *App) {
	a.PIDs = append(a.PIDs, b.PIDs...)
	if a.Kind == KindService && b.Kind != KindService {
		a.Kind, a.Decided = b.Kind, b.Decided
	}
	for _, s := range b.Sockets {
		if len(a.Sockets) < maxSockets && !slices.Contains(a.Sockets, s) {
			a.Sockets = append(a.Sockets, s)
		}
	}
	for _, f := range b.Folders {
		if len(a.Folders) < maxFolders && !slices.ContainsFunc(a.Folders, func(g Folder) bool { return g.Path == f.Path }) {
			a.Folders = append(a.Folders, f)
		}
	}
}

// accept notes the present folders and ports as known.
func (r *record) accept() (changed bool) {
	f, tcp, udp := r.news()
	r.KnownFolders, r.KnownPorts, r.KnownUDP = append(r.KnownFolders, f...), append(r.KnownPorts, tcp...), append(r.KnownUDP, udp...)
	return len(f)+len(tcp)+len(udp) > 0
}

// news returns the folders and ports that are not known.
func (r *record) news() (folders []string, tcp, udp []int) {
	for _, f := range r.App.Folders {
		if _, answered := r.Folders[f.Path]; !answered && !slices.Contains(r.KnownFolders, f.Path) {
			folders = append(folders, f.Path)
		}
	}
	unknown := func(proto string, known []int) []int {
		return slices.DeleteFunc(ports(r.App.Sockets, proto), func(p int) bool { return p >= firstEphemeral || slices.Contains(known, p) })
	}
	return folders, unknown("tcp", r.KnownPorts), unknown("udp", r.KnownUDP)
}

// view returns the application with the answers applied, or the best guess
// where there is none.
func (r *record) view() App {
	a := r.App
	a.Folders, a.Review, a.First, a.Last = slices.Clone(a.Folders), nil, r.First, r.Last
	a.Sockets = slices.SortedFunc(slices.Values(a.Sockets), func(x, y Socket) int {
		return cmp.Or(cmp.Compare(slices.Index(reaches, x.Reach), slices.Index(reaches, y.Reach)), cmp.Compare(x.Proto, y.Proto),
			cmp.Compare(x.Port, y.Port), cmp.Compare(x.Address, y.Address), cmp.Compare(x.Path, y.Path))
	})
	a.Reach = farthest(a.Sockets)
	if r.Kind != "" {
		a.Kind, a.Decided = r.Kind, true
	}
	for _, dir := range slices.Sorted(maps.Keys(r.Folders)) {
		if !slices.ContainsFunc(a.Folders, func(f Folder) bool { return f.Path == dir }) {
			a.Folders = append(a.Folders, Folder{Path: dir, Source: "your answer"})
		}
	}
	if a.Kind == KindService {
		a.Status = StatusNoNeed
		return a
	}
	watched, open, narrowed := 0, 0, false
	for i := range a.Folders {
		f := &a.Folders[i]
		want, answered := r.Folders[f.Path]
		switch {
		case TooBroad(f.Path):
			f.Note = "holds more than this application, so it is never watched as a whole"
			narrowed = narrowed || slices.ContainsFunc(slices.Collect(maps.Keys(r.Folders)), func(d string) bool { return under(d, f.Path) })
		case answered:
			f.Watch = want
		default:
			f.Watch = true
		}
		if f.Watch {
			watched++
		} else if !answered && !narrowed {
			open++
		}
	}
	switch {
	case watched == 0:
		a.Status = StatusUnwatched
	case open > 0:
		a.Status = StatusPartly
	default:
		a.Status = StatusWatched
	}
	a.Review = r.questions(&a)
	return a
}

// dataFolder reports whether a folder is probably full of files that the
// application stores, not of its code.
func dataFolder(dir string) bool {
	return slices.Contains([]string{"data", "media", "storage", "files", "backup", "backups", "library", "downloads", "music", "photos", "videos"},
		strings.ToLower(path.Base(dir)))
}

// questions returns what to ask. Only answers that change what perch does are
// worth a question.
func (r *record) questions(a *App) []*Question {
	var out []*Question
	if !a.Decided {
		return []*Question{{Text: "Is this a web application? Then perch scans what is written to its folders, and reports it when it starts a shell.",
			Options: []Answer{{What: AnswerKind, Value: KindWeb, Label: "Yes, a web application"}, {What: AnswerKind, Value: KindService, Label: "No, something else"}}}}
	}
	settled := false // the user has said something about folders
	for range r.Folders {
		settled = true
	}
	for _, f := range a.Folders {
		if _, answered := r.Folders[f.Path]; answered {
			continue
		}
		switch {
		case TooBroad(f.Path) && !settled:
			q := &Question{Text: f.Path + " is too broad to watch. Which folder in it is the application in?", Folder: true}
			if a.containerID == "" {
				for _, dir := range codeFolders(f.Path) {
					q.Options = append(q.Options, Answer{What: AnswerWatch, Value: dir, Label: "Watch " + dir})
				}
			}
			q.Options = append(q.Options, Answer{What: AnswerUnwatch, Value: f.Path, Label: "Watch nothing"})
			out = append(out, q)
		case !TooBroad(f.Path) && dataFolder(f.Path):
			out = append(out, &Question{Text: f.Path + " looks like a folder for data. Should perch scan what is written there?",
				Options: []Answer{{What: AnswerWatch, Value: f.Path, Label: "Yes, watch it"}, {What: AnswerUnwatch, Value: f.Path, Label: "No, only data"}}})
		}
	}
	if len(a.Folders) == 0 {
		out = append(out, &Question{Text: "perch could not find the folder of this application. Where is it?", Folder: true,
			Options: []Answer{{What: AnswerKind, Value: KindService, Label: "No folders"}}})
	}
	if folders, tcp, udp := r.news(); len(folders)+len(tcp)+len(udp) > 0 && len(a.PIDs) > 0 {
		var what []string
		for _, p := range tcp {
			what = append(what, "port "+strconv.Itoa(p))
		}
		for _, p := range udp {
			what = append(what, "UDP port "+strconv.Itoa(p))
		}
		what = append(what, folders...)
		out = append(out, &Question{Text: "It now uses " + strings.Join(what, ", ") + ", which it did not before. Is that expected?",
			Options: []Answer{{What: AnswerAccept, Label: "Yes"}}})
	}
	return out
}

// codeFolders returns the folders in dir that look like an application.
func codeFolders(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents[:min(len(ents), 200)] {
		sub := path.Join(dir, e.Name())
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || TooBroad(sub) || InDependencies(sub) {
			continue
		}
		files, _ := os.ReadDir(sub)
		if slices.ContainsFunc(files[:min(len(files), 500)], func(f os.DirEntry) bool {
			switch path.Ext(f.Name()) {
			case ".php", ".py", ".js", ".ts", ".rb", ".pl", ".jsp", ".war", ".jar", ".aspx", ".cs", ".go":
				return true
			}
			return slices.Contains([]string{"package.json", "requirements.txt", "pyproject.toml", "Gemfile", "composer.json", "pom.xml", "index.html"}, f.Name())
		}) {
			if out = append(out, sub); len(out) == 6 {
				break
			}
		}
	}
	return out
}

// settle works out what follows from the records. m.mu must be held.
func (m *Manager) settle() {
	m.watched, m.servers = map[string][]string{}, map[uint32]bool{}
	var all []string
	for _, key := range slices.Sorted(maps.Keys(m.records)) {
		a := m.records[key].view()
		if a.Kind == KindWeb && a.Decided {
			for _, pid := range a.PIDs {
				m.servers[uint32(pid)] = true
			}
		}
		id := a.containerID
		if a.Container != "" && id == "" {
			continue // it is not running, and will have another ID
		}
		for _, f := range a.Folders {
			if f.Watch {
				m.watched[id] = append(m.watched[id], f.Path+"/")
				if p := f.Path + "/"; !slices.Contains(all, p) {
					all = append(all, p)
				}
			}
		}
	}
	slices.Sort(all)
	if m.told == nil || !slices.Equal(all, m.told) {
		m.told = append([]string{}, all...)
		if m.cfg.OnFolders != nil {
			m.cfg.OnFolders(slices.Clone(all))
		}
	}
}

func (m *Manager) save() {
	if m.cfg.File == "" {
		return
	}
	if err := store.WriteJSONGz(m.cfg.File, m.records, 1); err != nil {
		slog.Warn("list of applications", "err", err)
	}
}

// List returns the applications: first those to review, then those that run,
// the most exposed ones first.
func (m *Manager) List() []App {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]App, 0, len(m.records))
	users := map[string][]string{}
	for _, r := range m.records {
		a := r.view()
		out = append(out, a)
		for _, f := range a.Folders {
			users[a.Container+":"+f.Path] = append(users[a.Container+":"+f.Path], a.Key)
		}
	}
	names := map[string]string{}
	for _, a := range out {
		names[a.Key] = a.Name
	}
	for _, a := range out {
		for i := range a.Folders {
			f := &a.Folders[i]
			var others []string
			for _, key := range users[a.Container+":"+f.Path] {
				if key != a.Key {
					others = append(others, names[key])
				}
			}
			if len(others) > 0 && f.Note == "" {
				slices.Sort(others)
				f.Note = "also used by " + strings.Join(slices.Compact(others), ", ")
			}
		}
	}
	slices.SortFunc(out, func(a, b App) int {
		return cmp.Or(-cmp.Compare(len(a.Review), len(b.Review)), -cmp.Compare(min(len(a.PIDs), 1), min(len(b.PIDs), 1)),
			cmp.Compare(slices.Index(reaches, a.Reach), slices.Index(reaches, b.Reach)), cmp.Compare(rankKind(a.Kind), rankKind(b.Kind)), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Key, b.Key))
	})
	return out
}

func rankKind(k string) int { return slices.Index([]string{KindAsk, KindWeb, KindService}, k) }

// ToReview returns how many applications have a question.
func (m *Manager) ToReview() (n uint64) {
	for _, a := range m.List() {
		if len(a.Review) > 0 {
			n++
		}
	}
	return n
}

// Answer applies a decision of the user.
func (m *Manager) Answer(ans Answer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.records[ans.Key]
	if r == nil {
		return fmt.Errorf("no application %q", ans.Key)
	}
	switch ans.What {
	case AnswerKind:
		if ans.Value != KindWeb && ans.Value != KindService {
			return fmt.Errorf("kind %q is not web or service", ans.Value)
		}
		r.Kind = ans.Value
	case AnswerWatch, AnswerUnwatch:
		dir := path.Clean(ans.Value)
		if !path.IsAbs(dir) || len(dir) > 250 || strings.ContainsRune(dir, 0) {
			return errors.New("the folder must be an absolute path of at most 250 characters")
		}
		if ans.What == AnswerWatch {
			if TooBroad(dir) {
				return fmt.Errorf("%s holds more than one application; name a folder in it", dir)
			}
			if st, err := os.Stat(dir); r.App.Container == "" && (err != nil || !st.IsDir()) {
				return fmt.Errorf("there is no folder %s", dir)
			}
		}
		if len(r.Folders) >= maxFolders {
			return errors.New("too many folders")
		}
		if r.Folders == nil {
			r.Folders = map[string]bool{}
		}
		r.Folders[dir] = ans.What == AnswerWatch
	case AnswerAccept:
		r.accept()
	case AnswerForget:
		r.Kind, r.Folders = "", nil
	default:
		return fmt.Errorf("unknown answer %q", ans.What)
	}
	m.settle()
	m.save()
	return nil
}

// Watches reports whether a file written in container c, or on the host if
// that is nil, belongs to an application whose files are to be scanned.
func (m *Manager) Watches(file string, c *event.Containment) bool {
	if m == nil {
		return false
	}
	id := ""
	if c != nil {
		id = c.ID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, dir := range m.watched[id] {
		if rest, ok := strings.CutPrefix(file, dir); ok && !InDependencies(rest) {
			return true
		}
	}
	return false
}

// IsServer reports whether pid belongs to a web application.
func (m *Manager) IsServer(pid uint32) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.servers[pid]
}
