package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/sysmon"
	"github.com/perch/perch/internal/timeline"
	"github.com/perch/perch/internal/version"
)

// printJSON writes v to stdout as indented JSON.
func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// ------------------------------------------------------------------ version

func runVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "print as JSON")
	fs.Parse(args)
	in := version.Get()
	if *jsonOut {
		return printJSON(struct {
			version.Info
			Yara bool `json:"yara"`
		}{in, scan.YaraSupported})
	}
	fmt.Printf("perch %s\n", in.Version)
	if in.Revision != "" {
		dirty := ""
		if in.Modified {
			dirty = " (modified)"
		}
		fmt.Printf("  revision:  %s%s\n", in.Revision, dirty)
	}
	if in.Time != "" {
		fmt.Printf("  built:     %s\n", in.Time)
	}
	fmt.Printf("  go:        %s\n", in.Go)
	fmt.Printf("  yara:      %v\n", scan.YaraSupported)
	return nil
}

// ------------------------------------------------------------------- report

func dirExists(p string) bool  { fi, err := os.Stat(p); return err == nil && fi.IsDir() }
func fileExists(p string) bool { fi, err := os.Stat(p); return err == nil && !fi.IsDir() }

func runReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory")
	file := fs.String("timeline", "", "timeline to summarise: a database directory or a single NDJSON file (default <state-dir>/db/timeline)")
	top := fs.Int("top", 10, "how many top rules/processes to show")
	jsonOut := fs.Bool("json", false, "print as JSON")
	fs.Parse(args)

	path := *file
	if path == "" {
		// Prefer the embedded database; fall back to a legacy single file.
		path = filepath.Join(*stateDir, "db", "timeline")
		if legacy := filepath.Join(*stateDir, "timeline.ndjson"); !dirExists(path) && fileExists(legacy) {
			path = legacy
		}
	}
	rep, err := timeline.Summarize(path, *top)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(rep)
	}

	fmt.Printf("timeline: %s\n", rep.Path)
	fmt.Printf("records:  %d", rep.Total)
	if rep.Excluded > 0 {
		fmt.Printf(" (%d excluded)", rep.Excluded)
	}
	fmt.Println()
	if rep.Oldest != nil && rep.Newest != nil {
		fmt.Printf("span:     %s  ->  %s  (%s)\n",
			rep.Oldest.Local().Format(time.DateTime), rep.Newest.Local().Format(time.DateTime),
			rep.Newest.Sub(*rep.Oldest).Round(time.Second))
	}
	if len(rep.Kinds) > 0 {
		fmt.Printf("kinds:    %s\n", kvLine(rep.Kinds))
	}
	if len(rep.Severities) > 0 {
		fmt.Printf("severity: %s\n", sevLine(rep.Severities))
	}
	printTop("top rules", rep.TopRules)
	printTop("top processes", rep.TopComms)
	return nil
}

func printTop(title string, cs []timeline.NameCount) {
	if len(cs) == 0 {
		return
	}
	fmt.Printf("\n%s:\n", title)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	for _, c := range cs {
		fmt.Fprintf(tw, "  %d\t%s\n", c.Count, c.Name)
	}
	tw.Flush()
}

// kvLine renders a small map as "a=1 b=2", keys sorted.
func kvLine(m map[string]int) string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var b strings.Builder
	for i, k := range ks {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%d", k, m[k])
	}
	return b.String()
}

// sevLine renders severities in ascending order of seriousness.
func sevLine(m map[string]int) string {
	var parts []string
	for _, s := range []string{"info", "low", "medium", "high", "critical"} {
		if v := m[s]; v > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", s, v))
		}
	}
	return strings.Join(parts, " ")
}

// ----------------------------------------------------------------------- ps

func runPs(args []string) error {
	fs := flag.NewFlagSet("ps", flag.ExitOnError)
	tree := fs.Bool("tree", false, "show as an indented process tree")
	sortBy := fs.String("sort", "cpu", "sort flat list by: cpu | mem | pid | threads")
	limit := fs.Int("n", 0, "show at most N processes (0 = all)")
	fs.Parse(args)

	procs := sysmon.Processes()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PID\tPPID\tUSER\tSTATE\tTHR\tRSS(MB)\tCPU(s)\tCOMMAND")
	if *tree {
		printProcTree(tw, procs)
	} else {
		sortProcs(procs, *sortBy)
		if *limit > 0 && *limit < len(procs) {
			procs = procs[:*limit]
		}
		for _, p := range procs {
			printProcRow(tw, p, "")
		}
	}
	return tw.Flush()
}

func printProcRow(tw *tabwriter.Writer, p sysmon.Process, indent string) {
	cmd := p.Cmdline
	if cmd == "" {
		cmd = "[" + p.Comm + "]"
	}
	fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%d\t%.1f\t%.1f\t%s%s\n",
		p.PID, p.PPID, userOr(p), p.State, p.Threads,
		float64(p.RSSKB)/1024, p.CPUSec, indent, trunc(cmd, 100))
}

func userOr(p sysmon.Process) string {
	if p.User != "" {
		return p.User
	}
	return fmt.Sprintf("%d", p.UID)
}

func sortProcs(ps []sysmon.Process, by string) {
	sort.SliceStable(ps, func(i, j int) bool {
		switch by {
		case "mem":
			return ps[i].RSSKB > ps[j].RSSKB
		case "pid":
			return ps[i].PID < ps[j].PID
		case "threads":
			return ps[i].Threads > ps[j].Threads
		default: // cpu
			return ps[i].CPUSec > ps[j].CPUSec
		}
	})
}

// printProcTree renders processes as a parent/child tree rooted at the lowest
// visible ancestors, children sorted by pid.
func printProcTree(tw *tabwriter.Writer, ps []sysmon.Process) {
	byPID := make(map[int]sysmon.Process, len(ps))
	children := map[int][]int{}
	present := map[int]bool{}
	for _, p := range ps {
		byPID[p.PID] = p
		present[p.PID] = true
	}
	for _, p := range ps {
		children[p.PPID] = append(children[p.PPID], p.PID)
	}
	for ppid := range children {
		sort.Ints(children[ppid])
	}
	var walk func(pid int, depth int)
	walk = func(pid int, depth int) {
		printProcRow(tw, byPID[pid], strings.Repeat("  ", depth))
		for _, c := range children[pid] {
			walk(c, depth+1)
		}
	}
	// Roots: a process whose parent is not in the snapshot (or itself).
	var roots []int
	for _, p := range ps {
		if p.PID == p.PPID || !present[p.PPID] {
			roots = append(roots, p.PID)
		}
	}
	sort.Ints(roots)
	for _, r := range roots {
		walk(r, 0)
	}
}
