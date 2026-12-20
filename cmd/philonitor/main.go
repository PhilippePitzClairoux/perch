// Command philonitor is an eBPF-based host monitor and lightweight EDR: it
// collects process, file, syscall and network telemetry in the kernel, runs
// detections (built-in, YAML, Sigma, threat intel, YARA) in userspace, and
// can respond by killing, quarantining and blocking.
//
// Subcommands:
//
//	philonitor [run] [flags]      monitor (default)
//	philonitor scan [flags] PATH  scan files or running processes
//	philonitor quarantine ...     list/restore/delete quarantined files
//	philonitor block ...          manage the executable blocklist
//	philonitor exclude ...        manage exclusions (allowlist false positives)
//	philonitor intel ...          update / query threat intelligence
//	philonitor clamav ...         download / inspect ClamAV signature databases
//	philonitor mitre [flags]      ATT&CK coverage report / Navigator layer
//	philonitor stop               stop a running (self-protected) monitor
package main

import (
	"fmt"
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
		err = runMonitor(args)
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
	case "mitre", "coverage":
		err = runMitre(args)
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
	fmt.Fprint(os.Stderr, `usage: philonitor <command> [flags]

commands:
  run          monitor the host (default when no command is given)
  scan         scan files, directories or running processes (hash/intel, YARA, package integrity)
  quarantine   list | restore ID [-to PATH] | delete ID | add PATH
  block        list | add (-path P | -sha256 H) [-reason R] | remove PATH|SHA256
  exclude      list | add [matchers] | remove ID|INDEX | test [matchers] | suggest | bundle  (allowlist false positives)
  intel        update | stats | lookup VALUE
  clamav       update | stats  (download and inspect ClamAV signature databases)
  mitre        ATT&CK coverage report (-gaps) or Navigator layer (-layer FILE)
  stop         ask a running monitor to exit (needed with -protect, which blocks signals)

Run "philonitor <command> -h" for the flags of a command.
`)
}

func setupLog(verbose bool) {
	lvl := slog.LevelInfo
	if verbose {
		lvl = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})))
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
	fmt.Fprintln(os.Stderr, "philonitor:", err)
	os.Exit(1)
}
