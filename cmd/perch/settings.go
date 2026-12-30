package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/perch/perch/internal/config"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/localname"
	"github.com/perch/perch/internal/syscalls"
)

// settingGroups orders the settings for the console. Every flag of
// `perch run` is in here or in oneShotFlags.
var settingGroups = []struct {
	title string
	names []string
}{
	{"Rules and signatures", []string{"rules", "sigma", "yara", "clamav", "clamav-update", "disable", "no-builtin", "sigma-min-severity",
		"sigma-all-statuses", "rules-pubkey", "rules-manifest"}},
	{"Alerts", []string{"min-severity", "dedup", "syscall-rate", "exclusions", "show-excluded", "suggest-exclusions", "suggest-threshold"}},
	{"Active response", []string{"respond", "respond-preview", "respond-min-alerts", "respond-severity", "respond-learn", "respond-exclude", "kill-on", "enforce"}},
	{"Self-protection", []string{"protect", "integrity", "integrity-interval", "ima"}},
	{"What to watch", []string{"containers", "dns", "lsm", "watch", "paths", "resolve-hosts", "browser"}},
	{"File scanning", []string{"scan", "sweep", "memory-scan", "memory-scan-interval", "verify-packages", "scan-workers", "scan-max-size", "scan-exclude", "scan-written", "web-paths", "applications", "application-definitions"}},
	{"Threat intelligence", []string{"intel", "intel-url", "intel-refresh", "otx-key-file", "otx-days"}},
	{"Vulnerabilities", []string{"vuln-scan", "vuln-scan-host", "vuln-interval", "vuln-native", "vuln-allow-pull", "vuln-compose-root", "trivy-path"}},
	{"Behaviour baselines", []string{"behavior", "behavior-min-obs", "behavior-min-age", "behavior-stall-span", "behavior-state"}},
	{"Web console", []string{"gui", "gui-auth", "gui-user", "gui-name", "gui-tls", "gui-trust", "timeline-addr"}},
	{"Timeline storage", []string{"timeline", "timeline-max", "timeline-keep-bytes", "timeline-segment-size", "timeline-max-age", "timeline-archive",
		"timeline-dir", "timeline-file", "timeline-compress", "timeline-max-size"}},
	{"Network of devices", []string{"network"}},
	{"Heartbeat", []string{"attest", "attest-interval", "attest-seed-file", "attest-syslog", "attest-syslog-insecure"}},
	{"Terminal output", []string{"json", "events", "pid", "stats", "top", "v"}},
	{"Files", []string{"state-dir", "control"}},
}

// oneShotFlags are not settings: they make perch print something and exit, or
// say where the settings are.
var oneShotFlags = []string{"config", "validate", "list-rules", "list-fields"}

var listSettings = []string{"rules", "sigma", "yara", "clamav", "disable", "respond", "respond-exclude", "kill-on",
	"watch", "paths", "scan-exclude", "web-paths", "intel", "intel-url", "events"}

// pathLists hold files and directories to load; missing ones are skipped when
// they come from the configuration file.
var pathLists = []string{"rules", "sigma", "yara", "clamav", "intel"}

var severities = []string{"info", "low", "medium", "high", "critical"}

var settingChoices = map[string][]string{
	"min-severity": severities, "respond-severity": severities, "sigma-min-severity": severities,
	"respond": {"kill", "quarantine", "block"},
	"events":  {"all", "exec", "exit", "fork", "net", "dns", "file", "syscall", "security", "enforce"},
}

func settingKind(f *flag.Flag) config.Kind {
	if slices.Contains(listSettings, f.Name) {
		return config.List
	}
	switch f.Value.(flag.Getter).Get().(type) {
	case bool:
		return config.Bool
	case int, int64, uint, uint64, float64:
		return config.Number
	}
	return config.String
}

func isSetting(name string) bool {
	return slices.ContainsFunc(settingGroups, func(g struct {
		title string
		names []string
	}) bool {
		return slices.Contains(g.names, name)
	})
}

// applyValues sets flags from configuration values, except those in skip.
func applyValues(fset *flag.FlagSet, values map[string]string, skip map[string]bool) error {
	var errs []error
	for name, v := range values {
		if !isSetting(name) {
			errs = append(errs, fmt.Errorf("unknown setting %q", name))
			continue
		}
		if skip[name] {
			continue
		}
		if settingKind(fset.Lookup(name)) == config.List {
			v = strings.Join(splitList(v), ",")
		}
		if err := fset.Set(name, v); err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not valid here", name, v))
		}
	}
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return errors.Join(errs...)
}

// check finds values that would make perch fail to start or misbehave.
func (o *runFlags) check() error {
	var errs []error
	bad := func(name, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", name, fmt.Sprintf(format, a...)))
	}
	for name, v := range map[string]string{"min-severity": *o.core.minSev, "respond-severity": *o.respond.minSev, "sigma-min-severity": *o.rules.sigmaMinSev} {
		if _, err := detect.ParseSeverity(v); err != nil {
			bad(name, "%v", err)
		}
	}
	for _, a := range splitList(*o.respond.actions) {
		if !slices.Contains(settingChoices["respond"], a) {
			bad("respond", "unknown action %q", a)
		}
	}
	if _, err := parseEventTypes(*o.core.showEvents); err != nil {
		bad("events", "%v", err)
	}
	for _, s := range splitList(*o.core.extraWatch) {
		if _, ok := syscalls.Number(s); !ok {
			bad("watch", "unknown syscall %q", s)
		}
	}
	for _, p := range splitList(*o.core.extraPaths) {
		if !filepath.IsAbs(p) || len(p) >= 256 {
			bad("paths", "%q is not an absolute path of at most 255 characters", p)
		}
	}
	for _, p := range splitList(*o.scan.webPaths) {
		if !filepath.IsAbs(p) || filepath.Clean(p) == "/" || len(p) >= 255 {
			bad("web-paths", "%q is not the absolute path of a folder of at most 254 characters, other than /", p)
		}
	}
	for name, d := range map[string]time.Duration{"integrity-interval": *o.integrity.interval, "attest-interval": *o.attest.interval,
		"intel-refresh": *o.intel.refresh, "vuln-interval": *o.vuln.interval} {
		if d < time.Second {
			bad(name, "must be at least 1s")
		}
	}
	if *o.core.dedup < 0 {
		bad("dedup", "must not be negative")
	}
	if *o.respond.minAlerts < 1 {
		bad("respond-min-alerts", "must be at least 1")
	}
	if *o.respond.learn < 0 {
		bad("respond-learn", "must not be negative")
	}
	if d := *o.scan.memoryIntv; d != 0 && d < time.Minute {
		bad("memory-scan-interval", "must be 0 or at least 1m")
	}
	if d := *o.scan.clamUpdate; d != 0 && d < time.Hour {
		bad("clamav-update", "must be 0 or at least 1h: the server blocks those who ask too often")
	}
	if d := *o.core.statsEvery; d != 0 && d < time.Second {
		bad("stats", "must be 0 or at least 1s")
	}
	for name, n := range map[string]int64{"scan-workers": int64(*o.scan.workers), "scan-max-size": *o.scan.maxSize, "timeline-max": int64(*o.timeline.max),
		"timeline-segment-size": *o.timeline.segSize, "timeline-keep-bytes": *o.timeline.keepBytes, "timeline-max-size": *o.timeline.maxFileSize,
		"suggest-threshold": int64(*o.behavior.suggestAfter), "top": int64(*o.core.top), "otx-days": int64(*o.intel.otxDays)} {
		if n < 1 {
			bad(name, "must be at least 1")
		}
	}
	if a := *o.timeline.addr; a != "" {
		host, port, err := net.SplitHostPort(a)
		if n, e := strconv.Atoi(port); err != nil || e != nil || n < 0 || n > 65535 {
			bad("timeline-addr", "expected host:port, such as 127.0.0.1:7117")
		} else if host != "127.0.0.1" && host != "localhost" {
			bad("timeline-addr", "the web console can only be on 127.0.0.1, not on %q", host)
		}
	}
	if u := *o.timeline.guiUser; u != "" {
		if _, err := user.Lookup(u); err != nil {
			bad("gui-user", "there is no account %q", u)
		}
	}
	if n := *o.timeline.guiName; n != "" {
		if err := localname.Check(n); err != nil {
			bad("gui-name", "%v", err)
		}
	}
	for name, f := range map[string]string{"rules-pubkey": *o.rules.rulesPubkey, "attest-seed-file": *o.attest.seedFile,
		"otx-key-file": *o.intel.otxKey, "trivy-path": *o.vuln.trivyPath} {
		if st, err := os.Stat(f); f != "" && (err != nil || !st.Mode().IsRegular()) {
			bad(name, "there is no file %s", f)
		}
	}
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return errors.Join(errs...)
}

// settings is the configuration of a running monitor.
type settings struct {
	path     string            // "" if there is no file
	explicit map[string]bool   // set on the command line
	running  map[string]string // values in effect
	loaded   []byte            // the file as read at startup
	notices  []string          // for the log
	rejected string            // why the previous restart was undone
	restart  chan struct{}

	mu sync.Mutex // serialises edits
}

// Set for the process that perch restarts into.
const (
	envRestarted = "PERCH_RESTARTED" // the configuration file to go back to if it fails
	envRejected  = "PERCH_REJECTED"  // why the last one failed
)

func previousPath(path string) string { return path + ".previous" }

// loadSettings applies the configuration file to the flags not given on the
// command line, creating the default file if there is none.
func loadSettings(fset *flag.FlagSet, o *runFlags) (*settings, error) {
	s := &settings{explicit: map[string]bool{}, running: map[string]string{}, restart: make(chan struct{}, 1), rejected: os.Getenv(envRejected)}
	os.Unsetenv(envRejected) // not for child processes
	fset.Visit(func(f *flag.Flag) { s.explicit[f.Name] = true })
	defer func() {
		fset.VisitAll(func(f *flag.Flag) { s.running[f.Name] = f.Value.String() })
	}()
	path := *o.config
	if path == "" || *o.core.listFields != "" {
		return s, nil
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root := os.Geteuid() == 0
	doc, raw, err := config.Load(path)
	if errors.Is(err, fs.ErrNotExist) && !s.explicit["config"] {
		if !root || *o.core.listRules || *o.core.validate {
			return s, nil
		}
		if err := config.Write(path, config.Default); err != nil {
			return nil, fmt.Errorf("create the configuration file: %w", err)
		}
		s.notices = append(s.notices, "created "+path+" with the recommended settings")
		doc, raw, err = config.Load(path)
	}
	if errors.Is(err, fs.ErrPermission) && !root && !s.explicit["config"] {
		s.notices = append(s.notices, "cannot read "+path+" without root; using only the command line")
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	values, err := doc.Values()
	if err != nil {
		return nil, err
	}
	checked := raw
	// Earlier versions could be reached from other computers. A setting for that
	// must not keep the monitor from starting after an upgrade.
	if host, port, err := net.SplitHostPort(values["timeline-addr"]); err == nil && host != "127.0.0.1" && host != "localhost" && !s.explicit["timeline-addr"] {
		here := "127.0.0.1:" + port
		s.notices = append(s.notices, "timeline-addr: the web console can only be on 127.0.0.1; using "+here+" instead of "+values["timeline-addr"])
		values["timeline-addr"] = here
		doc.Set("timeline-addr", here, config.String)
		if checked, err = doc.Bytes(); err != nil {
			return nil, err
		}
	}
	if err := s.checkFile(checked); err != nil {
		return nil, fmt.Errorf("configuration %s:\n%w", path, err)
	}
	if err := applyValues(fset, values, s.explicit); err != nil {
		return nil, err
	}
	s.path, s.loaded = path, raw
	// A console should always come back after a restart, and a fresh install
	// has no signatures yet: load what is there.
	for _, name := range pathLists {
		if _, ok := values[name]; !ok || s.explicit[name] {
			continue
		}
		var have []string
		for _, p := range splitList(values[name]) {
			if _, err := os.Stat(p); err != nil {
				s.notices = append(s.notices, fmt.Sprintf("%s: skipped %s, which cannot be found", name, p))
				continue
			}
			have = append(have, p)
		}
		fset.Set(name, strings.Join(have, ","))
	}
	return s, nil
}

func (s *settings) log() {
	if s.path != "" {
		slog.Info("configuration", "file", s.path)
	}
	for _, n := range s.notices {
		slog.Warn("configuration: " + n)
	}
	if s.rejected != "" {
		slog.Error("configuration: went back to the previous settings", "reason", s.rejected)
	}
}

// started is called once the monitor works with this configuration.
func (s *settings) started() { os.Unsetenv(envRestarted) }

// restarted reports whether this start is a restart from the console.
func (s *settings) restarted() bool { return os.Getenv(envRestarted) != "" }

var errRestart = errors.New("restart requested")

// superviseMonitor runs the monitor and restarts it into a new process image
// on request. If it then cannot start, it restores the previous configuration.
func superviseMonitor(args []string) error {
	err := runMonitor(args)
	if errors.Is(err, errRestart) {
		return reexec()
	}
	path := os.Getenv(envRestarted)
	if err == nil || path == "" {
		return err
	}
	os.Unsetenv(envRestarted)
	fmt.Fprintln(os.Stderr, "perch: the new configuration does not work, going back to the previous one:", err)
	if e := os.Rename(path, path+".rejected"); e != nil {
		return errors.Join(err, e)
	}
	b, e := os.ReadFile(previousPath(path))
	if e == nil {
		e = config.Write(path, b)
	}
	if e != nil {
		return errors.Join(err, e)
	}
	os.Setenv(envRejected, err.Error())
	return reexec()
}

func reexec() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return fmt.Errorf("restart: %w", syscall.Exec(exe, os.Args, os.Environ()))
}

// SettingView is one setting as the console shows it.
type SettingView struct {
	Name     string      `json:"name"`
	Kind     config.Kind `json:"kind"`
	Help     string      `json:"help"`
	Choices  []string    `json:"choices,omitempty"`
	Default  string      `json:"default"`
	Value    string      `json:"value"`             // after the next restart
	InFile   bool        `json:"in_file"`           // set by the file
	Fixed    bool        `json:"fixed,omitempty"`   // set on the command line, which wins
	Pending  bool        `json:"pending,omitempty"` // differs from what is running
	NotFound []string    `json:"not_found,omitempty"`
}

type settingGroup struct {
	Title    string        `json:"title"`
	Settings []SettingView `json:"settings"`
}

type settingsView struct {
	Path     string         `json:"path"`
	Error    string         `json:"error,omitempty"` // the file cannot be used as it is
	Rejected string         `json:"rejected,omitempty"`
	Pending  bool           `json:"pending"` // a restart would change something
	Groups   []settingGroup `json:"groups"`
}

// read returns the file as it is now, which may have been edited by hand.
func (s *settings) read() (*config.Doc, map[string]string, error) {
	if s.path == "" {
		return nil, nil, errors.New("perch runs without a configuration file")
	}
	doc, _, err := config.Load(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		doc, err = config.Parse(nil)
	}
	if err != nil {
		return nil, nil, err
	}
	values, err := doc.Values()
	return doc, values, err
}

// View implements timeline.Settings.
func (s *settings) View() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := settingsView{Path: s.path, Rejected: s.rejected}
	_, values, err := s.read()
	fset, _ := newRunFlags(flag.ContinueOnError)
	if err == nil {
		err = applyValues(fset, values, nil)
	}
	if err != nil {
		v.Error = err.Error()
	}
	for _, g := range settingGroups {
		vg := settingGroup{Title: g.title}
		for _, name := range g.names {
			f := fset.Lookup(name)
			x := SettingView{Name: name, Kind: settingKind(f), Help: f.Usage, Choices: settingChoices[name],
				Default: f.DefValue, Value: f.Value.String(), Fixed: s.explicit[name]}
			_, x.InFile = values[name]
			now := x.Value
			if slices.Contains(pathLists, name) {
				var have []string
				for _, p := range splitList(x.Value) {
					if _, err := os.Stat(p); err != nil {
						x.NotFound = append(x.NotFound, p)
					} else {
						have = append(have, p)
					}
				}
				now = strings.Join(have, ",")
			}
			if x.Fixed {
				x.Value, x.NotFound = s.running[name], nil
			} else if v.Error == "" && now != s.running[name] {
				x.Pending, v.Pending = true, true
			}
			vg.Settings = append(vg.Settings, x)
		}
		v.Groups = append(v.Groups, vg)
	}
	return v
}

// Save implements timeline.Settings. A nil value returns a setting to its
// default. It returns a description of each change.
func (s *settings) Save(changes map[string]*string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, old, err := s.read()
	if err != nil {
		return nil, err
	}
	fset, _ := newRunFlags(flag.ContinueOnError)
	var done []string
	for name, v := range changes {
		if !isSetting(name) {
			return nil, fmt.Errorf("unknown setting %q", name)
		}
		if s.explicit[name] {
			return nil, fmt.Errorf("%s is set on the command line", name)
		}
		f := fset.Lookup(name)
		was, ok := old[name]
		if !ok {
			was = f.DefValue
		}
		if v == nil {
			doc.Delete(name)
			done = append(done, fmt.Sprintf("%s: %q -> default", name, was))
			continue
		}
		if strings.ContainsFunc(*v, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return nil, fmt.Errorf("%s: control characters are not allowed", name)
		}
		if slices.Contains(pathLists, name) {
			for _, p := range splitList(*v) {
				if _, err := os.Stat(p); err != nil && !slices.Contains(splitList(was), p) {
					return nil, fmt.Errorf("%s: cannot find %s", name, p)
				}
			}
		}
		doc.Set(name, strings.TrimSpace(*v), settingKind(f))
		done = append(done, fmt.Sprintf("%s: %q -> %q", name, was, *v))
	}
	b, err := doc.Bytes()
	if err != nil {
		return nil, err
	}
	if err := s.checkFile(b); err != nil {
		return nil, err
	}
	slices.Sort(done)
	return done, config.Write(s.path, b)
}

// checkFile tests a configuration as the next start would use it.
func (s *settings) checkFile(b []byte) error {
	doc, err := config.Parse(b)
	if err != nil {
		return err
	}
	values, err := doc.Values()
	if err != nil {
		return err
	}
	fset, o := newRunFlags(flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	for name := range s.explicit {
		if v, ok := s.running[name]; ok && isSetting(name) {
			fset.Set(name, v)
		}
	}
	if err := applyValues(fset, values, s.explicit); err != nil {
		return err
	}
	return o.check()
}

// Restart implements timeline.Settings. The monitor stops and starts again
// with the file as it is now.
func (s *settings) Restart() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		_, b, err := config.Load(s.path)
		if err == nil {
			err = s.checkFile(b)
		}
		if err == nil {
			err = config.Write(previousPath(s.path), s.loaded)
		}
		if err != nil {
			return err
		}
		os.Setenv(envRestarted, s.path)
	}
	time.AfterFunc(300*time.Millisecond, func() { // let the reply out first
		select {
		case s.restart <- struct{}{}:
		default:
		}
	})
	return nil
}

// runConfig implements `perch config`.
func runConfig(args []string) error {
	fset := flag.NewFlagSet("config", flag.ExitOnError)
	path := fset.String("config", config.DefaultPath, "configuration file")
	fset.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch config init | check [-config FILE]")
		fset.PrintDefaults()
	}
	verb, _ := parseSub(fset, args, "")
	switch verb {
	case "init":
		if _, err := os.Lstat(*path); err == nil {
			fmt.Println(*path, "already exists; left as it is")
			return nil
		}
		if err := config.Write(*path, config.Default); err != nil {
			return err
		}
		fmt.Println("created", *path)
		return nil
	case "check":
		_, b, err := config.Load(*path)
		if err != nil {
			return err
		}
		if err := (&settings{}).checkFile(b); err != nil {
			return fmt.Errorf("%s:\n%w", *path, err)
		}
		fmt.Println(*path, "is valid")
		return nil
	}
	fset.Usage()
	return errors.New("expected init or check")
}
