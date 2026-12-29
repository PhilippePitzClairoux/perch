package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/perch/perch/internal/incident"
)

// runIncidents prints what the running or last perch saved.
func runIncidents(args []string) error {
	fset := flag.NewFlagSet("incidents", flag.ExitOnError)
	jsonOut := fset.Bool("json", false, "JSON output")
	all := fset.Bool("all", false, "also closed ones")
	id := fset.Int("id", 0, "show the signals of this incident")
	stateDir := fset.String("state-dir", "/var/lib/perch", "state directory of perch")
	fset.Parse(args)
	list, err := incident.Load(filepath.Join(*stateDir, "db", "docs", "incidents.json.gz"))
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(i incident.Incident) bool {
		return *id != 0 && i.ID != *id || *id == 0 && !*all && i.Status != incident.Open
	})
	if *id != 0 && len(list) == 0 {
		return fmt.Errorf("no incident %d", *id)
	}
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(list)
	}
	if len(list) == 0 {
		fmt.Println("no incidents")
		return nil
	}
	const at = "2006-01-02 15:04:05"
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if *id == 0 {
		fmt.Fprintln(w, "ID\tSEVERITY\tSTATUS\tLAST\tALERTS\tKINDS\tINCIDENT")
		for _, i := range list {
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%d\t%s\t%q\n", i.ID, i.Severity, i.Status, i.Last.Local().Format(at), i.Alerts, strings.Join(i.Kinds, ", "), i.Title)
		}
		return w.Flush()
	}
	i := list[0]
	fmt.Printf("%q (%s, %s)\nprograms: %q\ntactics:  %s\n\n", i.Title, i.Severity, i.Status, strings.Join(i.Chain, " > "), strings.Join(i.Tactics, ", "))
	for _, s := range i.Signals {
		more := ""
		if s.Count > 1 {
			more = fmt.Sprintf(" (%d times)", s.Count)
		}
		if s.Excluded {
			more += " (excluded)"
		}
		if s.Why != "" {
			more += " [" + s.Why + "]"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%q%s\n", s.First.Local().Format(at), s.Severity, s.Kind, s.Rule, s.Message, more)
	}
	return w.Flush()
}
