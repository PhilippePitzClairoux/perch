package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
	list := m.List()
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(list)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "APPLICATION\tDEFINITION\tRUNS AS\tPORTS\tFOLDERS\tSTATUS")
	for _, a := range list {
		var folders []string
		for _, f := range a.Folders {
			folders = append(folders, f.Path)
		}
		where := a.Unit
		if a.Container != "" {
			where = "container " + a.Container
		}
		status := a.Status
		if len(a.Review) > 0 {
			status += ", to review"
		}
		fmt.Fprintf(w, "%q\t%s\t%s\t%s\t%q\t%s\n", a.Name, a.Definition, where, strings.Trim(fmt.Sprint(a.Ports), "[]"), folders, status)
	}
	return w.Flush()
}
