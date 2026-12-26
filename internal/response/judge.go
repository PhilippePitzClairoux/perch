package response

import (
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/pathclass"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/state"
)

const (
	judgeWindow     = time.Hour // alerts are counted over this time
	maxCounted      = 1000      // per process; more makes no difference
	usualShare      = 0.95      // of the processes with alerts have no more than usual
	generations     = 3         // of parents that an alert counts for
	baselineVersion = 2         // 1 did not count for parents
	usualFrom       = 20        // processes, before that says anything
)

// Judge decides when a process is malicious: if it raises more alerts within an
// hour than processes of the same program, and nearly all of any program, did
// while the baseline was learned. The alerts of a process count for the shells
// that led to it too, see lineage.
type Judge struct {
	min   int           // alerts that are never enough
	learn time.Duration // how long the baseline is learned

	mu    sync.Mutex
	procs map[process]*tally
	base  baseline
}

// baseline is what is usual on this computer.
type baseline struct {
	Version int            `json:"version"`
	Since   time.Time      `json:"since"`
	Most    map[string]int `json:"most"`  // alerts that one process of a program had within an hour
	Peaks   map[int]int    `json:"peaks"` // how many processes had that many at most
}

type process struct {
	pid   uint32
	start string // "" in history
	exe   string
}

// subject is a process that an alert counts for.
type subject struct {
	process
	name string // in the baseline
	// known says that it only counts if it raised a severe alert itself.
	known bool
}

type tally struct {
	times  []time.Time
	pids   []uint32  // of times
	from   []process // that raised them, without repeats
	images []image   // of these
	rules  []string  // of times
	severe time.Time
	peak   int
	judged bool
	own    bool     // it raised a severe alert itself
	files  []string // that match signatures
}

// Verdict is about a process that is malicious.
type Verdict struct {
	Count, Usual int
	Rules        []string  // that were matched, without repeats
	Since        time.Time // of the first of these alerts
	Files        []string  // that it has to do with and that match signatures
	PIDs         []uint32  // that raised the alerts
	Origin       string    // the program that started it all, if it is not to blame

	from   []process
	images []image
}

// image is the file that a process runs.
type image struct {
	path string
	key  scan.FileKey
}

func (v Verdict) String() string {
	s := fmt.Sprintf("%d alerts within an hour", v.Count)
	if len(v.PIDs) > 1 {
		s += fmt.Sprintf(" from %d processes", len(v.PIDs))
	}
	s += fmt.Sprintf(", more than the usual %d: %s", v.Usual, strings.Join(v.Rules, ", "))
	if v.Origin != "" {
		s += "; started by " + v.Origin
	}
	return s
}

// NewJudge returns a judge without a baseline.
func NewJudge(min int, learn time.Duration) *Judge {
	return &Judge{min: min, learn: learn, procs: map[process]*tally{},
		base: baseline{Version: baselineVersion, Since: time.Now(), Most: map[string]int{}, Peaks: map[int]int{}}}
}

// Ready returns when the baseline is complete.
func (j *Judge) Ready() time.Time {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.base.Since.Add(j.learn)
}

var versionInPath = regexp.MustCompile(`\d+(\.\d+)+`)

// program is what the baseline knows a program by: an update must not make it
// another one, and in containers a path says nothing without the image.
func program(exe, comm string, c *event.Containment) string {
	if exe == "" {
		exe = comm
	}
	exe = versionInPath.ReplaceAllString(exe, "*")
	if c != nil {
		exe = c.Image + "|" + exe
	}
	return exe
}

// wrappers only start another program.
var wrappers = map[string]bool{"sudo": true, "su": true, "doas": true, "env": true, "nohup": true, "setsid": true, "timeout": true,
	"script": true, "xargs": true, "nice": true, "stdbuf": true, "time": true}

// oneLiner matches an interpreter that was given its program as an argument,
// such as python3 -c 'import pty; ...'.
var oneLiner = regexp.MustCompile(`^\S+( -\S+)*? -[A-Za-z]*[ce]( |$)|^\S*php\S* -r `)

// shellLike reports whether what a process starts is what it is told to do: the
// alerts of these programs say more about it than its own.
func shellLike(exe, comm, cmdline string) bool {
	name := exe
	if name == "" || filepath.Base(name) == "busybox" {
		name = strings.TrimPrefix(comm, "-")
	}
	return detect.IsShell(name) || wrappers[filepath.Base(name)] || detect.IsInterpreter(name) && oneLiner.MatchString(cmdline)
}

// lineage returns the processes that an alert counts for: the one that raised
// it, and up to three generations of shells that led to it. It ends at the
// program that started the first shell, the origin: a web server that was made
// to start a shell is not to blame. An origin that is no part of the system
// counts too if it raised a severe alert itself.
func lineage(a *detect.Alert) (who []subject, origin string) {
	who = []subject{{process: process{pid: a.PID, exe: a.Exe}, name: program(a.Exe, a.Comm, a.Container)}}
	info := a.AncestryInfo
	if len(info) == 0 || info[0].PID != a.PID {
		return who, ""
	}
	shells := 0 // at the start of who
	if shellLike(a.Exe, a.Comm, info[0].Cmdline) {
		shells = 1
	}
	for i, p := range info[1:] {
		if p.PID <= 1 {
			origin = cmp.Or(p.Exe, p.Comm)
			break
		}
		s := subject{process: process{pid: p.PID, exe: p.Exe}, name: program(p.Exe, p.Comm, a.Container)}
		if !shellLike(p.Exe, p.Comm, p.Cmdline) {
			origin = cmp.Or(p.Exe, p.Comm)
			if s.known = true; i < generations && p.Exe != "" && pathclass.Of(p.Exe) != pathclass.System {
				who = append(who, s)
			}
			break
		}
		if i < generations {
			who = append(who, s)
		}
	}
	// What is usual for a shell depends on who uses it.
	for i := range who {
		if !who[i].known && (i > 0 || shells > 0) && origin != "" {
			who[i].name += " from " + program(origin, "", nil)
		}
	}
	return who, origin
}

// Learn adds an alert from before perch was started, in order of time. since is
// when the history begins.
func (j *Judge) Learn(a *detect.Alert, since time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if since.Before(j.base.Since) {
		j.base.Since = since
	}
	if a != nil && a.Severity >= detect.SevLow {
		who, _ := lineage(a)
		for _, s := range who {
			if s.known && !j.suspect(s.process) {
				continue
			}
			if t, _ := j.count(s, a); s.pid == a.PID && a.Severity >= detect.SevHigh {
				t.own = true
			}
		}
	}
}

// Learned reports whether there is a baseline from before.
func (j *Judge) Learned() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.base.Most) > 0
}

// Adopt takes over the baseline that another judge learned from history. What
// this one learned since it was started is little next to that.
func (j *Judge) Adopt(o *Judge) {
	b := o.SaveState().(baseline)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.base = b
}

// count adds an alert to its process. While the baseline is learned, and as long
// as the count is not unusual, it becomes part of the baseline.
func (j *Judge) count(s subject, a *detect.Alert) (t *tally, usual int) {
	p, name := s.process, s.name
	t = j.procs[p]
	if t == nil {
		if len(j.procs) >= 4096 {
			for q, old := range j.procs {
				if a.Time.Sub(old.times[len(old.times)-1]) > judgeWindow {
					delete(j.procs, q)
				}
			}
		}
		t = &tally{}
		j.procs[p] = t
	}
	old := 0
	for old < len(t.times) && (a.Time.Sub(t.times[old]) > judgeWindow || len(t.times)-old >= maxCounted) {
		old++
	}
	t.times, t.rules, t.pids = append(t.times[old:], a.Time), append(t.rules[old:], a.Rule.ID), append(t.pids[old:], a.PID)

	usual = max(j.min, j.base.Most[name], j.usual())
	learning := a.Time.Before(j.base.Since.Add(j.learn))
	if n := len(t.times); n > j.base.Most[name] && (n <= usual || learning) {
		j.base.Most[name] = n
	}
	// Only its own: busy shells must not raise what is usual for all others.
	own := 0
	for _, pid := range t.pids {
		if pid == p.pid {
			own++
		}
	}
	if own > t.peak && (own <= usual || learning) {
		if t.peak > 0 {
			j.base.Peaks[t.peak]--
		}
		j.base.Peaks[own]++
		t.peak = own
	}
	return t, usual
}

// suspect reports whether a process raised a severe alert itself.
func (j *Judge) suspect(p process) bool {
	t := j.procs[p]
	return t != nil && t.own
}

// usual returns how many alerts nearly all processes stay within.
func (j *Judge) usual() int {
	total, most := 0, 0
	for n, procs := range j.base.Peaks {
		total += procs
		most = max(most, n)
	}
	if total < usualFrom {
		return 0
	}
	sum := 0
	for n := 1; n <= most; n++ {
		if sum += j.base.Peaks[n]; float64(sum) >= usualShare*float64(total) {
			return n
		}
	}
	return most
}

// Add counts an alert for who, the process that raised it first and then its
// parents. img is the file of the first, if known. If one of them has become
// malicious, it returns the topmost and a verdict, once for each. That takes at
// least one alert of severity severe.
func (j *Judge) Add(a *detect.Alert, who []subject, img image, severe detect.Severity) (int, *Verdict) {
	if a.Severity < detect.SevLow {
		return 0, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	tallies, usual := make([]*tally, len(who)), make([]int, len(who))
	for i, s := range who {
		if s.known && !j.suspect(s.process) {
			continue
		}
		var t *tally
		t, usual[i] = j.count(s, a)
		tallies[i] = t
		if a.Severity >= severe {
			t.severe, t.own = a.Time, t.own || i == 0
		}
		if !slices.Contains(t.from, who[0].process) && len(t.from) < 64 {
			t.from = append(t.from, who[0].process)
		}
		if img.path != "" && !slices.Contains(t.images, img) && len(t.images) < 16 {
			t.images = append(t.images, img)
		}
		if path, _ := a.Details["path"].(string); path != "" && aboutContent(a.Rule.ID) && !slices.Contains(t.files, path) && len(t.files) < 16 {
			t.files = append(t.files, path)
		}
	}
	if a.Time.Before(j.base.Since.Add(j.learn)) {
		return 0, nil
	}
	for i := len(who) - 1; i >= 0; i-- {
		t := tallies[i]
		if t == nil || t.judged || len(t.times) <= usual[i] || t.severe.IsZero() || a.Time.Sub(t.severe) > judgeWindow {
			continue
		}
		for _, below := range tallies[:i+1] {
			if below != nil {
				below.judged = true
			}
		}
		rules, pids := slices.Clone(t.rules), slices.Clone(t.pids)
		slices.Sort(rules)
		slices.Sort(pids)
		return i, &Verdict{Count: len(t.times), Usual: usual[i], Rules: slices.Compact(rules), Since: t.times[0], Files: slices.Clone(t.files),
			PIDs: slices.Compact(pids), from: slices.Clone(t.from), images: slices.Clone(t.images)}
	}
	return 0, nil
}

// StateName, SaveState and LoadState keep the baseline over restarts.
func (j *Judge) StateName() string { return "response-baseline" }

func (j *Judge) SaveState() any {
	j.mu.Lock()
	defer j.mu.Unlock()
	b := baseline{Version: baselineVersion, Since: j.base.Since, Most: map[string]int{}, Peaks: map[int]int{}}
	for k, v := range j.base.Most {
		b.Most[k] = v
	}
	for k, v := range j.base.Peaks {
		b.Peaks[k] = v
	}
	return b
}

func (j *Judge) LoadState(read func(any) error, _ state.Gap) error {
	var b baseline
	if err := read(&b); err != nil {
		return err
	}
	if b.Version != baselineVersion || b.Since.IsZero() || b.Since.After(time.Now()) || b.Most == nil || b.Peaks == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.base = b
	return nil
}
