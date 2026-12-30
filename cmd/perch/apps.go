package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/perch/perch/internal/apps"
	"github.com/perch/perch/internal/container"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/scan"
)

// appDefinitions is the folder with the user's own definitions.
func appDefinitions(dir, stateDir string) string {
	if dir != "" {
		return dir
	}
	return filepath.Join(stateDir, "applications")
}

// runApps lists the applications of this moment, without the answers given in
// the console. It is also the way to try out a definition.
func runApps(args []string) error {
	fs := flag.NewFlagSet("apps", flag.ExitOnError)
	files := fs.Bool("files", false, "also list those that only use socket files (Unix sockets)")
	jsonOut := fs.Bool("json", false, "JSON output")
	dir := fs.String("definitions", appDefinitions("", "/var/lib/perch"), "folder with your own YAML definitions")
	fs.Parse(args)
	defs, err := apps.Load(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "note: without root, only your own programs are found")
	}
	procs := proc.NewTable()
	if err := procs.Seed(); err != nil {
		return err
	}
	containers := container.NewResolver(procs)
	containers.Seed()
	m := apps.New(apps.Config{Definitions: defs, Container: containers.Of, Script: scan.ScriptArgs})
	m.Refresh(time.Now())
	time.Sleep(time.Second) // tells lasting UDP sockets from those of a moment
	m.Refresh(time.Now())
	list := m.List()
	if !*files && !*jsonOut {
		n := len(list)
		list = slices.DeleteFunc(list, func(a apps.App) bool { return a.Reach == apps.ReachFile && len(a.Review) == 0 })
		if n -= len(list); n > 0 {
			defer fmt.Fprintf(os.Stderr, "%d more only use socket files, see -files\n", n)
		}
	}
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(list)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "APPLICATION\tDEFINITION\tRUNS AS\tREACHABLE FROM\tSOCKETS\tFOLDERS\tSTATUS")
	for _, a := range list {
		var folders []string
		for _, f := range a.Folders {
			folders = append(folders, f.Path)
		}
		where := cmp.Or(a.Unit, a.Program)
		if a.Container != "" {
			where = "container " + a.Container
		}
		status := a.Status
		if len(a.Review) > 0 {
			status += ", to review"
		}
		fmt.Fprintf(w, "%q\t%s\t%s\t%s\t%s\t%q\t%s\n", a.Name, a.Definition, where, reachNames[a.Reach], socketNames(a.Sockets), folders, status)
	}
	return w.Flush()
}

var reachNames = map[string]string{apps.ReachNetwork: "other computers", apps.ReachContainer: "container network", apps.ReachComputer: "this computer", apps.ReachFile: "socket file"}

func socketNames(sockets []apps.Socket) string {
	var out []string
	for _, s := range sockets {
		name := fmt.Sprintf("%s/%d", s.Proto, s.Port)
		if s.Address != "" {
			name = s.Proto + "/" + net.JoinHostPort(s.Address, strconv.Itoa(s.Port))
		}
		if s.Proto == "unix" {
			name = strconv.Quote(s.Path)
		}
		if s.Publishes != 0 {
			name += fmt.Sprintf(" (to %d)", s.Publishes)
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	if more := len(out) - 6; more > 0 {
		out = append(out[:6], fmt.Sprintf("%d more", more))
	}
	return strings.Join(out, ", ")
}
