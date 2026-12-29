// Package incident combines alerts into incidents. A single alert is a signal
// and proves little; several different ones about the same chain of programs or
// the same file tell a story.
package incident

import (
	"cmp"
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

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/mitre"
	"github.com/perch/perch/internal/store"
)

const (
	// quiet is how long after its last signal an incident takes up new ones.
	quiet = time.Hour
	// keep is how long an incident is remembered after its last signal.
	keep = 90 * 24 * time.Hour

	maxIncidents = 1000
	maxGroups    = 5000 // incidents, and signals that are none yet
	maxSignals   = 200  // different ones in an incident
	maxLinks     = 2000 // in an incident
)

// Status of an incident.
const (
	Open     = "open"
	Resolved = "resolved"    // the user dealt with it
	Harmless = "false alarm" // it was none
)

// Signal is an alert in an incident, or several that say the same.
type Signal struct {
	Rule     string    `json:"rule"`
	Name     string    `json:"name"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Count    int       `json:"count"`
	PID      uint32    `json:"pid,omitempty"`
	Comm     string    `json:"comm,omitempty"`
	MITRE    []string  `json:"mitre,omitempty"`
	Excluded bool      `json:"excluded,omitempty"`
}

// Incident is a group of signals that belong together.
type Incident struct {
	ID        int                `json:"id"` // 0 until there is enough for an incident
	Title     string             `json:"title"`
	Severity  string             `json:"severity"`
	Status    string             `json:"status"`
	First     time.Time          `json:"first"`
	Last      time.Time          `json:"last"`
	Closed    time.Time          `json:"closed,omitzero"`
	Alerts    int                `json:"alerts"` // all, also those that say the same
	Signals   []Signal           `json:"signals"`
	Tactics   []string           `json:"tactics"` // in the order they were seen
	Chain     []string           `json:"chain"`   // programs that led to the first signal, outermost first
	Container *event.Containment `json:"container,omitempty"`
	// Links are what other signals are recognised by: processes and files.
	Links map[string]time.Time `json:"links,omitempty"`
}

// Tracker combines alerts.
type Tracker struct {
	file   string
	self   uint32 // process of perch, whose own checks have nothing in common
	OnOpen func(Incident)

	mu     sync.Mutex
	next   int
	groups []*Incident
	byLink map[string]*Incident // the open group for each link
	dirty  bool
}

type saved struct {
	Boot   string      `json:"boot"`
	Next   int         `json:"next"`
	Groups []*Incident `json:"groups"`
}

// New returns a tracker that keeps its incidents in file ("" for memory only).
// fresh is set if there was no such file yet.
func New(file string, self uint32) (t *Tracker, fresh bool) {
	t = &Tracker{file: file, self: self, next: 1, byLink: map[string]*Incident{}}
	if file == "" {
		return t, true
	}
	var s saved
	ok, err := store.ReadJSONGz(file, &s)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("incidents start over: they are unreadable", "file", file, "err", err)
	}
	if !ok || err != nil {
		return t, true
	}
	t.next = max(s.Next, 1)
	for _, g := range s.Groups {
		if g == nil || len(g.Signals) == 0 {
			continue
		}
		if s.Boot != bootID() { // process numbers mean something else now
			maps.DeleteFunc(g.Links, func(l string, _ time.Time) bool { return strings.HasPrefix(l, "p:") })
		}
		if g.Links == nil {
			g.Links = map[string]time.Time{}
		}
		t.groups = append(t.groups, g)
		if g.Status == Open {
			for l := range g.Links {
				t.byLink[l] = g
			}
		}
	}
	return t, false
}

// bootID identifies the time since the computer was started.
func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

// Add takes up an alert.
func (t *Tracker) Add(a *detect.Alert) {
	links, chain := t.linksOf(a)
	if len(links) == 0 {
		return
	}
	t.mu.Lock()
	opened := t.add(a, links, chain)
	t.dirty = true
	var copied Incident
	if opened != nil {
		copied = opened.public()
	}
	t.mu.Unlock()
	if opened != nil && t.OnOpen != nil {
		t.OnOpen(copied)
	}
}

// add returns the incident if it became one just now.
func (t *Tracker) add(a *detect.Alert, links, chain []string) *Incident {
	var g *Incident
	for _, l := range links {
		o := t.byLink[l]
		if o == nil || o == g || a.Time.Sub(o.Last) > quiet {
			continue
		}
		if g == nil {
			g = o
			continue
		}
		// The alert connects two groups. An incident that the user may have
		// seen keeps its number, the older one if both have.
		if g.ID == 0 && o.ID != 0 || g.ID != 0 && o.ID != 0 && o.ID < g.ID {
			g, o = o, g
		}
		t.merge(g, o)
	}
	if g == nil {
		if len(t.groups) >= maxGroups {
			t.clean(a.Time)
		}
		if len(t.groups) >= maxGroups {
			t.remove(t.groups[0])
		}
		g = &Incident{Status: Open, First: a.Time, Last: a.Time, Chain: chain, Container: a.Container, Links: map[string]time.Time{}}
		t.groups = append(t.groups, g)
	}
	g.signal(signalOf(a))
	for _, l := range links {
		if _, ok := g.Links[l]; ok || len(g.Links) < maxLinks {
			g.Links[l] = a.Time
			t.byLink[l] = g
		}
	}
	g.assess()
	if g.ID == 0 && g.enough() {
		g.ID = t.next
		t.next++
		return g
	}
	return nil
}

func signalOf(a *detect.Alert) Signal {
	return Signal{Rule: a.Rule.ID, Name: cmp.Or(a.Rule.Name, a.Rule.ID), Severity: strings.ToLower(a.Severity.String()), Message: a.Message,
		First: a.Time, Last: a.Time, Count: 1, PID: a.PID, Comm: a.Comm, MITRE: a.Rule.MITRE, Excluded: a.Excluded}
}

func (g *Incident) signal(s Signal) {
	g.Alerts += s.Count
	if s.First.Before(g.First) {
		g.First = s.First
	}
	if s.Last.After(g.Last) {
		g.Last = s.Last
	}
	for i := range g.Signals {
		o := &g.Signals[i]
		if o.Rule == s.Rule && o.Comm == s.Comm && o.Excluded == s.Excluded && (o.Message == s.Message || len(g.Signals) >= maxSignals) {
			o.Count += s.Count
			if s.Last.After(o.Last) {
				o.Last = s.Last
			}
			if s.First.Before(o.First) {
				o.First = s.First
			}
			if rank(s.Severity) > rank(o.Severity) {
				o.Severity = s.Severity
			}
			return
		}
	}
	if len(g.Signals) < maxSignals || rank(s.Severity) >= rank("high") && len(g.Signals) < 2*maxSignals {
		g.Signals = append(g.Signals, s)
	}
}

func (t *Tracker) merge(into, from *Incident) {
	for _, s := range from.Signals {
		into.signal(s)
	}
	slices.SortStableFunc(into.Signals, func(a, b Signal) int { return a.First.Compare(b.First) })
	if len(from.Signals) > 0 && len(into.Signals) > 0 && into.Signals[0].First.Equal(from.Signals[0].First) {
		into.Chain = from.Chain
	}
	for l, at := range from.Links {
		if len(into.Links) < maxLinks {
			into.Links[l] = at
			t.byLink[l] = into
		} else if t.byLink[l] == from {
			delete(t.byLink, l)
		}
	}
	from.Links = nil
	t.remove(from)
}

func (t *Tracker) remove(g *Incident) {
	for l := range g.Links {
		if t.byLink[l] == g {
			delete(t.byLink, l)
		}
	}
	t.groups = slices.DeleteFunc(t.groups, func(o *Incident) bool { return o == g })
}

var severities = []string{"info", "low", "medium", "high", "critical"}

func rank(severity string) int { return slices.Index(severities, severity) }

// family is what a rule says something about. Rules that all look at the
// content of a file are one signal, however many of them match.
func family(rule string) string {
	name, _, _ := strings.Cut(rule, ":")
	switch name {
	case "YARA_MATCH", "CLAMAV_SIGNATURE_MATCH", "INTEL_FILE_HASH", "MEMORY_MATCH":
		return "content"
	}
	return rule
}

// enough reports whether the signals make an incident: at least two different
// ones that are not about the same moment, of which one is of medium severity
// and not excluded.
func (g *Incident) enough() bool {
	serious := slices.ContainsFunc(g.Signals, func(s Signal) bool { return !s.Excluded && rank(s.Severity) >= rank("medium") })
	if !serious {
		return false
	}
	for i, a := range g.Signals {
		for _, b := range g.Signals[i+1:] {
			sameMoment := a.PID == b.PID && a.First.Sub(b.First).Abs() < 100*time.Millisecond
			if family(a.Rule) != family(b.Rule) && !sameMoment {
				return true
			}
		}
	}
	return false
}

// broad is how many tactics make an incident severe by themselves.
const broad = 4

// assess works out title, severity and tactics from the signals.
func (g *Incident) assess() {
	g.Tactics = []string{}
	top := -1
	kinds := map[string]bool{}
	for i, s := range g.Signals {
		kinds[s.Rule] = true
		for _, id := range s.MITRE {
			// The first technique is what the rule is mainly about.
			if tech, ok := mitre.Lookup(id); ok && len(tech.Tactics) > 0 {
				if !slices.ContainsFunc(tech.Tactics, func(x string) bool { return slices.Contains(g.Tactics, x) }) {
					g.Tactics = append(g.Tactics, tech.Tactics[0])
				}
				break
			}
		}
		if s.Excluded {
			continue
		}
		if top < 0 || rank(s.Severity) > rank(g.Signals[top].Severity) {
			top = i
		}
	}
	if top < 0 {
		g.Severity, g.Title = "info", g.Signals[0].Name
		return
	}
	g.Severity, g.Title = g.Signals[top].Severity, g.Signals[top].Name
	if len(g.Tactics) >= broad && rank(g.Severity) < rank("high") {
		g.Severity = "high"
	}
	if len(g.Chain) > 0 {
		g.Title = g.Chain[0] + ": " + g.Title
	}
	if n := len(kinds) - 1; n > 0 {
		g.Title += fmt.Sprintf(", and %d more", n)
	}
}

// public is a copy without what only the tracker needs.
func (g *Incident) public() Incident {
	c := *g
	c.Links = nil
	c.Signals, c.Tactics, c.Chain = slices.Clone(g.Signals), slices.Clone(g.Tactics), slices.Clone(g.Chain)
	return c
}

// List returns the incidents, open ones first, then the latest.
func (t *Tracker) List() []Incident {
	out := []Incident{}
	if t == nil {
		return out
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, g := range t.groups {
		if g.ID != 0 {
			out = append(out, g.public())
		}
	}
	slices.SortFunc(out, func(a, b Incident) int {
		if (a.Status == Open) != (b.Status == Open) {
			if a.Status == Open {
				return -1
			}
			return 1
		}
		return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(b.ID, a.ID))
	})
	return out
}

// Severe returns how many open incidents are of high or critical severity.
func (t *Tracker) Severe() (n uint64) {
	for _, g := range t.List() {
		if g.Status == Open && rank(g.Severity) >= rank("high") {
			n++
		}
	}
	return n
}

// SetStatus closes or reopens an incident. A closed one takes up no more
// signals: what happens after that is another incident.
func (t *Tracker) SetStatus(id int, status string) error {
	if !slices.Contains([]string{Open, Resolved, Harmless}, status) {
		return fmt.Errorf("unknown status %q", status)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	i := slices.IndexFunc(t.groups, func(g *Incident) bool { return g.ID == id && id != 0 })
	if i < 0 {
		return fmt.Errorf("no incident %d", id)
	}
	g := t.groups[i]
	g.Status, g.Closed, t.dirty = status, time.Time{}, true
	for l := range g.Links {
		if status == Open && t.byLink[l] == nil {
			t.byLink[l] = g
		} else if status != Open && t.byLink[l] == g {
			delete(t.byLink, l)
		}
	}
	if status != Open {
		g.Closed = time.Now()
	}
	return nil
}

// clean drops what is over: signals that never became an incident after a
// while, and old incidents. t.mu must be held.
func (t *Tracker) clean(now time.Time) {
	extra := -maxIncidents
	for _, g := range t.groups {
		if g.ID != 0 {
			extra++
		}
	}
	for _, g := range slices.Clone(t.groups) {
		idle := now.Sub(g.Last)
		if g.ID == 0 && idle > quiet || idle > keep || g.ID != 0 && extra > 0 {
			if g.ID != 0 {
				extra--
			}
			t.remove(g)
			t.dirty = true
		} else if idle > quiet && len(g.Links) > 0 {
			for l := range g.Links {
				if t.byLink[l] == g {
					delete(t.byLink, l)
				}
			}
			g.Links, t.dirty = map[string]time.Time{}, true
		}
	}
}

// Save writes the incidents if they have changed.
func (t *Tracker) Save(now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.clean(now)
	if !t.dirty || t.file == "" {
		return
	}
	if err := store.WriteJSONGz(t.file, saved{bootID(), t.next, t.groups}, 1); err != nil {
		slog.Warn("incidents could not be saved", "err", err)
		return
	}
	t.dirty = false
}

// Load reads the incidents in a file, for the command line.
func Load(file string) ([]Incident, error) {
	var s saved
	if ok, err := store.ReadJSONGz(file, &s); err != nil || !ok {
		return nil, cmp.Or(err, fs.ErrNotExist)
	}
	t := &Tracker{groups: slices.DeleteFunc(s.Groups, func(g *Incident) bool { return g == nil })}
	return t.List(), nil
}

// ------------------------------------------------------------------- links

// separators start programs that have nothing to do with each other.
var separators = map[string]bool{}

func init() {
	for name := range strings.FieldsSeq(`systemd init systemd-executor (sd-pam) cron crond atd anacron
		sshd sshd-session sshd-auth login su sudo-rs getty agetty gdm gdm3 gdm-session-worker gdm-wayland-session gdm-x-session sddm sddm-helper lightdm
		gnome-shell gnome-session gnome-session-binary gnome-session-b plasmashell kwin_wayland kwin_x11 startplasma-wayland startplasma-x11 krunner ksmserver xfce4-session xfce4-panel
		cinnamon cinnamon-session mate-session mate-panel lxqt-session lxqt-panel sway Hyprland i3 dbus-daemon dbus-broker dbus-broker-launch
		gnome-terminal-server gnome-terminal kgx ptyxis ptyxis-agent konsole xterm alacritty kitty foot wezterm-gui tilix terminator xfce4-terminal ghostty tmux screen
		containerd containerd-shim containerd-shim-runc-v2 dockerd docker-init podman conmon crio runc crun kubelet tini dumb-init supervisord s6-svscan runit`) {
		separators[name] = true
	}
}

func separates(p detect.ProcInfo) bool {
	if p.PID <= 1 {
		return true
	}
	name := path.Base(p.Exe)
	if p.Exe == "" {
		name = p.Comm
	}
	// tmux calls itself "tmux: server".
	return separators[name] || separators[p.Comm] || strings.HasPrefix(p.Comm, "tmux")
}

// linksOf returns what connects an alert with others: the process, those that
// led to it, and files that are not part of the system. chain names the
// programs, outermost first.
func (t *Tracker) linksOf(a *detect.Alert) (links, chain []string) {
	if a.PID == t.self {
		return nil, nil
	}
	lineage := a.AncestryInfo
	if len(lineage) == 0 && a.PID > 1 {
		lineage = []detect.ProcInfo{{PID: a.PID, Comm: a.Comm, Exe: a.Exe}}
	}
	for i, p := range lineage {
		if separates(p) || p.PID == t.self {
			// An alert about such a program itself is not about all it started.
			break
		}
		links = append(links, "p:"+strconv.FormatUint(uint64(p.PID), 10))
		name := p.Comm
		if p.Exe != "" {
			name = path.Base(p.Exe)
		}
		if i < 12 {
			chain = append(chain, name)
		}
	}
	slices.Reverse(chain)
	where := ""
	if a.Container != nil {
		where = a.Container.ID
	}
	files := map[string]bool{ownFile(a.Exe): true}
	for _, k := range []string{"path", "script"} {
		s, _ := a.Details[k].(string)
		files[ownFile(s)] = true
	}
	switch e := a.Event.(type) {
	case *event.File:
		if e.Write() {
			files[ownFile(e.Path)], files[ownFile(e.Path2)] = true, true
		}
	case *event.Exec:
		files[ownFile(e.Filename)] = true
	}
	delete(files, "")
	for _, f := range slices.Sorted(maps.Keys(files)) {
		links = append(links, "f:"+where+":"+f)
	}
	return links, chain
}

// ownFile returns the path of a file unless it is part of the system: that two
// programs use /bin/sh or /etc/shadow does not connect them.
func ownFile(p string) string {
	if !path.IsAbs(p) {
		return ""
	}
	p = path.Clean(p)
	for _, dir := range []string{"/usr/", "/bin/", "/sbin/", "/lib", "/etc/passwd", "/etc/shadow", "/etc/group", "/proc/", "/sys/", "/dev/", "/run/", "/opt/", "/snap/", "/nix/store/"} {
		if strings.HasPrefix(p, dir) && !strings.HasPrefix(p, "/dev/shm/") && !strings.HasPrefix(p, "/usr/local/") {
			return ""
		}
	}
	return p
}
