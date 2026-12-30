// Command perch is an eBPF-based host monitor and lightweight EDR: it
// collects process, file, syscall and network telemetry in the kernel, runs
// detections (built-in, YAML, Sigma, threat intel, YARA) in userspace, and
// can respond by killing, quarantining and blocking.
//
// Subcommands:
//
//	perch [run] [flags]      monitor (default)
//	perch config ...         create or check the configuration file
//	perch scan [flags] PATH  scan files or running processes
//	perch quarantine ...     list/restore/delete quarantined files
//	perch block ...          manage the executable blocklist
//	perch exclude ...        manage exclusions (allowlist false positives)
//	perch intel ...          update / query threat intelligence
//	perch clamav ...         download / inspect ClamAV signature databases
//	perch deps ...           inventory system packages and container images
//	perch browser ...        list URLs visited from browsers (history)
//	perch mitre [flags]      ATT&CK coverage report / Navigator layer
//	perch stop               stop a running (self-protected) monitor
package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = superviseMonitor(args)
	case "config":
		err = runConfig(args)
	case "scan":
		err = runScan(args)
	case "quarantine", "q":
		err = runQuarantine(args)
	case "block":
		err = runBlock(args)
	case "exclude", "exclusions":
		err = runExclude(args)
	case "intel":
		err = runIntel(args)
	case "clamav":
		err = runClamav(args)
	case "deps", "dependencies":
		err = runDeps(args)
	case "incidents", "incident":
		err = runIncidents(args)
	case "apps", "applications":
		err = runApps(args)
	case "network", "net":
		err = runNetwork(args)
	case "browser", "browse", "history":
		err = runBrowser(args)
	case "vulndb":
		err = runVulnDB(args)
	case "rules":
		err = runRules(args)
	case "mitre", "coverage":
		err = runMitre(args)
	case "report":
		err = runReport(args)
	case "ps":
		err = runPs(args)
	case "doctor", "preflight":
		err = runDoctor(args)
	case "version", "--version":
		err = runVersion(args)
	case "stop":
		err = runStop(args)
	case "help", "-h", "--help":
		usage()
		return
	default:
		usage()
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fatal(err)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: perch <command> [flags]

commands:
  run          monitor the host (default when no command is given)
  config       init | check  (create or validate the configuration file)
  scan         scan files, directories or running processes (hash/intel, YARA, package integrity)
  quarantine   list | restore ID [-to PATH] | delete ID | add PATH
  block        list | add (-path P | -sha256 H) [-reason R] | remove PATH|SHA256 | export FILE | import FILE
  exclude      list | add [matchers] | remove ID|INDEX | test [matchers] | suggest | bundle  (allowlist false positives)
  intel        update | stats | lookup VALUE
  clamav       update | stats  (download and inspect ClamAV signature databases)
  deps         inventory system packages and container images (docker/podman/k8s); -vuln scans for CVEs
  incidents    list the incidents that alerts were combined into (-id N for the signals of one)
  apps         list the exposed applications: all that bind sockets, and their folders
  network      create | invite | join | status | remove | leave  (send the alerts of several devices to a main one)
  browser      list URLs visited from browsers (Chrome/Chromium/Edge/Brave/Vivaldi/Opera, Firefox)
  vulndb       sync | info  (manage the offline OSV database for the embedded scanner)
  rules        keygen | sign | verify  (signed provenance for rule packs)
  mitre        ATT&CK coverage report (-gaps) or Navigator layer (-layer FILE)
  report       summarise a timeline NDJSON file (counts, top rules/processes)
  ps           snapshot the live process tree from /proc
  doctor       preflight checks: kernel, BPF LSM, limits, YARA, privileges
  version      print build version and feature flags
  stop         ask a running monitor to exit (needed with -protect, which blocks signals)

Run "perch <command> -h" for the flags of a command.
`)
}

func setupLog(verbose bool, w io.Writer) {
	lvl := slog.LevelInfo
	if verbose {
		lvl = slog.LevelDebug
	}
	if w == nil {
		w = os.Stderr
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: lvl})))
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "perch:", err)
	os.Exit(1)
}
