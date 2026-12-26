package response

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/state"
)

const (
	judgeWindow = time.Hour // alerts are counted over this time
	maxCounted  = 1000      // per process; more makes no difference
	usualShare  = 0.95      // of the processes with alerts have no more than usual
	usualFrom   = 20        // processes, before that says anything
)

// Judge decides when a process is malicious: if it raises more alerts within an
// hour than processes of the same program, and nearly all of any program, did
// while the baseline was learned.
type Judge struct {
	min   int           // alerts that are never enough
	learn time.Duration // how long the baseline is learned

	mu    sync.Mutex
	procs map[process]*tally
	base  baseline
}

// baseline is what is usual on this computer.
type baseline struct {
	Since time.Time      `json:"since"`
	Most  map[string]int `json:"most"`  // alerts that one process of a program had within an hour
	Peaks map[int]int    `json:"peaks"` // how many processes had that many at most
}

type process struct {
	pid   uint32
	start string // "" in history
	exe   string
}

type tally struct {
	times  []time.Time
	rules  []string // of times
	severe time.Time
	peak   int
	judged bool
	files  []string // that match signatures
}

// Verdict is about a process that is malicious.
type Verdict struct {
	Count, Usual int
	Rules        []string  // that were matched, without repeats
	Since        time.Time // of the first of these alerts
	Files        []string  // that it has to do with and that match signatures
}

func (v Verdict) String() string {
	return fmt.Sprintf("%d alerts within an hour, more than the usual %d: %s", v.Count, v.Usual, strings.Join(v.Rules, ", "))
}

// NewJudge returns a judge without a baseline.
func NewJudge(min int, learn time.Duration) *Judge {
	return &Judge{min: min, learn: learn, procs: map[process]*tally{},
		base: baseline{Since: time.Now(), Most: map[string]int{}, Peaks: map[int]int{}}}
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
func program(a *detect.Alert) string {
	name := a.Exe
	if name == "" {
		name = a.Comm
	}
	name = versionInPath.ReplaceAllString(name, "*")
	if a.Container != nil {
		name = a.Container.Image + "|" + name
	}
	return name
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
		j.count(process{pid: a.PID, exe: a.Exe}, a)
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
func (j *Judge) count(p process, a *detect.Alert) (t *tally, usual int) {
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
	t.times, t.rules = append(t.times[old:], a.Time), append(t.rules[old:], a.Rule.ID)

	name := program(a)
	usual = max(j.min, j.base.Most[name], j.usual())
	if n := len(t.times); n > t.peak && (n <= usual || a.Time.Before(j.base.Since.Add(j.learn))) {
		if t.peak > 0 {
			j.base.Peaks[t.peak]--
		}
		j.base.Peaks[n]++
		t.peak = n
		j.base.Most[name] = max(j.base.Most[name], n)
	}
	return t, usual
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

// Add counts an alert of a running process, and returns a verdict once: when
// the process has become malicious. That takes at least one alert of severity
// severe.
func (j *Judge) Add(a *detect.Alert, start string, severe detect.Severity) *Verdict {
	if a.Severity < detect.SevLow {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	t, usual := j.count(process{a.PID, start, ""}, a)
	if a.Severity >= severe {
		t.severe = a.Time
	}
	if path, _ := a.Details["path"].(string); path != "" && aboutContent(a.Rule.ID) && !slices.Contains(t.files, path) && len(t.files) < 16 {
		t.files = append(t.files, path)
	}
	if t.judged || len(t.times) <= usual || t.severe.IsZero() || a.Time.Sub(t.severe) > judgeWindow ||
		a.Time.Before(j.base.Since.Add(j.learn)) {
		return nil
	}
	t.judged = true
	rules := slices.Clone(t.rules)
	slices.Sort(rules)
	return &Verdict{len(t.times), usual, slices.Compact(rules), t.times[0], t.files}
}

// StateName, SaveState and LoadState keep the baseline over restarts.
func (j *Judge) StateName() string { return "response-baseline" }

func (j *Judge) SaveState() any {
	j.mu.Lock()
	defer j.mu.Unlock()
	b := baseline{Since: j.base.Since, Most: map[string]int{}, Peaks: map[int]int{}}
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
	if b.Since.IsZero() || b.Since.After(time.Now()) || b.Most == nil || b.Peaks == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.base = b
	return nil
}
