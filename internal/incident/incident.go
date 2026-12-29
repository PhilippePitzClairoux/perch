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
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/mitre"
	"github.com/perch/perch/internal/store"
)

const (
	// Links hold for this long after the last alert with them. Process numbers
	// are used again at some point.
	processesHold = 4 * time.Hour
	othersHold    = 24 * time.Hour
	// together is how close in time an alert about the whole computer has to be.
	together = 5 * time.Minute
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
	// Kind is what it is about: program, network, DNS, file, malware, kernel or
	// computer.
	Kind string `json:"kind"`
	// Why says what connects it with the others; empty for the first.
	Why string `json:"why,omitempty"`
	// Loose signals are only connected by time. They explain, and count for
	// neither severity nor title.
	Loose bool `json:"loose,omitempty"`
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
	Kinds     []string           `json:"kinds"`   // of the signals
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
	// Names returns the names an address was looked up by (may be nil). It
	// connects a DNS lookup with the connection that followed.
	Names func(netip.Addr) []string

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
	if a.PID == 0 || a.PID == t.self {
		if aboutPerch[a.Rule.ID] {
			return
		}
		links = append(links, wholeComputer)
	}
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
	sig := signalOf(a)
	sig.Kind = t.kindOf(a)
	for _, l := range links {
		o := t.byLink[l]
		if o == nil || o == g || a.Time.Sub(o.Links[l]) > holds(l) {
			continue
		}
		if g == nil {
			g, sig.Why = o, why(l)
			continue
		}
		// The alert connects two groups. An incident that the user may have
		// seen keeps its number, the older one if both have.
		if g.ID == 0 && o.ID != 0 || g.ID != 0 && o.ID != 0 && o.ID < g.ID {
			g, o = o, g
		}
		t.merge(g, o, why(l), false)
	}
	if slices.Contains(links, wholeComputer) && (g == nil || sig.Why == why(wholeComputer)) {
		// It has no program, so what happens at the same time is the best hint.
		if o := t.current(a.Time); o != nil && o != g {
			if g != nil && g.ID == 0 {
				t.merge(o, g, why(wholeComputer), true)
			}
			if g == nil || g.ID == 0 {
				g, sig.Why = o, why(wholeComputer)
			}
		}
		sig.Loose = g != nil && slices.ContainsFunc(g.Signals, func(s Signal) bool { return s.PID != 0 && s.PID != t.self })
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
	if len(g.Chain) == 0 {
		g.Chain = chain
	}
	g.signal(sig)
	for _, l := range links {
		if l == wholeComputer && sig.Loose {
			continue // or one such alert after another would never let it end
		}
		if _, ok := g.Links[l]; ok || len(g.Links) < maxLinks {
			g.Links[l] = a.Time
			t.byLink[l] = g
		}
	}
	g.assess()
	if g.ID != 0 || !g.enough() {
		return nil
	}
	g.ID = t.next
	t.next++
	// What the computer itself showed just before belongs to the story as well.
	if o := t.byLink[wholeComputer]; o != nil && o != g && o.ID == 0 && a.Time.Sub(o.Links[wholeComputer]) <= together {
		t.merge(g, o, why(wholeComputer), true)
		g.assess()
	}
	return g
}

// current returns the most severe open incident of this moment.
func (t *Tracker) current(now time.Time) (best *Incident) {
	active := func(g *Incident) bool {
		return slices.ContainsFunc(g.Signals, func(s Signal) bool { return !s.Loose && now.Sub(s.Last) <= together })
	}
	for _, g := range t.groups {
		if g.ID != 0 && g.Status == Open && now.Sub(g.Last) <= together && active(g) &&
			(best == nil || cmp.Or(cmp.Compare(rank(g.Severity), rank(best.Severity)), g.Last.Compare(best.Last)) > 0) {
			best = g
		}
	}
	return best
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

// merge moves the signals of a group into another one, for the reason given.
func (t *Tracker) merge(into, from *Incident, why string, loose bool) {
	for i, s := range from.Signals {
		if i == 0 && s.Why == "" {
			s.Why = why
		}
		s.Loose = s.Loose || loose
		into.signal(s)
	}
	slices.SortStableFunc(into.Signals, func(a, b Signal) int { return a.First.Compare(b.First) })
	if len(from.Signals) > 0 && len(into.Signals) > 0 && into.Signals[0].First.Equal(from.Signals[0].First) {
		if !loose {
			into.Signals[0].Why = ""
		}
		if len(from.Chain) > 0 {
			into.Chain = from.Chain
		}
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
	serious := slices.ContainsFunc(g.Signals, func(s Signal) bool { return !s.Excluded && !s.Loose && rank(s.Severity) >= rank("medium") })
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
	g.Tactics, g.Kinds = []string{}, []string{}
	top := -1
	kinds := map[string]bool{}
	for i, s := range g.Signals {
		kinds[s.Rule] = true
		if !slices.Contains(g.Kinds, s.Kind) {
			g.Kinds = append(g.Kinds, s.Kind)
		}
		for _, id := range s.MITRE {
			if s.Loose {
				break
			}
			// The first technique is what the rule is mainly about.
			if tech, ok := mitre.Lookup(id); ok && len(tech.Tactics) > 0 {
				if !slices.ContainsFunc(tech.Tactics, func(x string) bool { return slices.Contains(g.Tactics, x) }) {
					g.Tactics = append(g.Tactics, tech.Tactics[0])
				}
				break
			}
		}
		if s.Excluded || s.Loose {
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
	c.Signals, c.Tactics, c.Chain, c.Kinds = slices.Clone(g.Signals), slices.Clone(g.Tactics), slices.Clone(g.Chain), slices.Clone(g.Kinds)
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
		for l, at := range g.Links {
			if now.Sub(at) > holds(l) {
				delete(g.Links, l)
				if t.byLink[l] == g {
					delete(t.byLink, l)
				}
				t.dirty = true
			}
		}
		if g.ID == 0 && len(g.Links) == 0 || now.Sub(g.Last) > keep || g.ID != 0 && extra > 0 {
			if g.ID != 0 {
				extra--
			}
			t.remove(g)
			t.dirty = true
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

// wholeComputer links alerts that are about no program, such as a hidden
// kernel module, a DNS tunnel or a new USB device.
const wholeComputer = "h:"

// aboutPerch are alerts on the state of perch that say nothing about an attack.
var aboutPerch = map[string]bool{"ATTEST_SINK_UNREACHABLE": true, "ATTEST_SINK_RECOVERED": true, "SENSOR_EVENTS_DROPPED": true}

// holds returns how long a link connects alerts.
func holds(link string) time.Duration {
	switch link[:2] {
	case "p:", "c:":
		return processesHold
	case wholeComputer:
		return together
	}
	return othersHold
}

// why says in words what a link stands for.
func why(link string) string {
	_, what, _ := strings.Cut(link, ":")
	switch link[:2] {
	case "p:":
		return "same chain of programs"
	case "f:":
		_, file, _ := strings.Cut(what, ":")
		return "same file " + file
	case "s:":
		return "same file content"
	case "n:":
		return "same address " + what
	case "d:":
		return "same domain " + what
	case "c:":
		return "same container"
	}
	return "around the same time"
}

// kindOf says what an alert is about.
func (t *Tracker) kindOf(a *detect.Alert) string {
	id := a.Rule.ID
	switch {
	case family(id) == "content":
		return "malware"
	case strings.HasPrefix(id, "DNS_"):
		return "DNS"
	}
	switch id {
	case "SYN_FLOOD", "LARGE_UPLOAD", "DEFAULT_GATEWAY_CHANGED", "GATEWAY_MAC_CHANGED", "PORT_SCAN", "BEACONING":
		return "network"
	case "BINARY_MODIFIED", "UNPACKAGED_SYSTEM_BINARY", "PACKED_EXECUTABLE", "PADDED_EXECUTABLE", "EMBEDDED_PAYLOAD":
		return "file"
	case "UNSIGNED_KERNEL_MODULE", "HIDDEN_KERNEL_MODULE", "KERNEL_TAINTED":
		return "kernel"
	}
	switch a.Event.(type) {
	case *event.Net:
		return "network"
	case *event.DNS:
		return "DNS"
	case *event.File:
		return "file"
	case *event.Syscall, *event.Security:
		return "kernel"
	}
	if a.PID == 0 || a.PID == t.self {
		return "computer"
	}
	return "program"
}

// linksOf returns what connects an alert with others: the process, those that
// led to it, files that are not part of the system, the container, and who it
// is in contact with. chain names the programs, outermost first.
func (t *Tracker) linksOf(a *detect.Alert) (links, chain []string) {
	lineage := a.AncestryInfo
	if a.PID == t.self {
		lineage = nil // one of perch's own checks
	}
	if len(lineage) == 0 && a.PID > 1 && a.PID != t.self {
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
	files := map[string]bool{}
	if a.PID != t.self {
		files[ownFile(a.Exe)] = true
	}
	remote := map[string]bool{}
	address := func(ip netip.Addr, port uint16) {
		// Everybody asks the same DNS server.
		if ip = ip.Unmap(); port == 53 || !ip.IsGlobalUnicast() {
			return
		}
		remote["n:"+ip.String()] = true
		if t.Names != nil {
			for _, name := range t.Names(ip) {
				remote[domainLink(name)] = true
			}
		}
	}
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
	case *event.Net:
		if e.Dir != event.NetListen {
			address(e.Dst, e.DstPort)
		}
	case *event.DNS:
		remote[domainLink(e.Query)] = true
	}
	for _, k := range []string{"domain", "indicator"} {
		s, _ := a.Details[k].(string)
		if ip, err := netip.ParseAddr(s); err == nil {
			address(ip, 0)
		} else {
			remote[domainLink(s)] = true
		}
	}
	if path, _ := a.Details["path"].(string); ownFile(path) != "" {
		if sum, _ := a.Details["sha256"].(string); sum != "" {
			links = append(links, "s:"+sum)
		}
	}
	delete(files, "")
	for _, f := range slices.Sorted(maps.Keys(files)) {
		links = append(links, "f:"+where+":"+f)
	}
	delete(remote, "")
	links = append(links, slices.Sorted(maps.Keys(remote))...)
	if where != "" {
		links = append(links, "c:"+where)
	}
	return links, chain
}

// domainLink links the names of one owner, such as a.example.com and
// b.example.com, but not the customers of a hosting company.
func domainLink(name string) string {
	d, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(strings.TrimSuffix(name, ".")))
	if err != nil || strings.ContainsAny(d, "/: ") || strings.HasSuffix(d, ".arpa") {
		return ""
	}
	return "d:" + d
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
