package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	iofs "io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/perch/perch/internal/browser"
	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/deps"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/exclude"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/mitre"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/response"
	"github.com/perch/perch/internal/rules"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/suggest"
)

// ------------------------------------------------------------------- scan

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	var (
		jsonOut   = fs.Bool("json", false, "JSON lines output")
		yaraPaths = fs.String("yara", "", "YARA rule files or directories (comma separated)")
		clamPaths = fs.String("clamav", "", "ClamAV signature databases (.cvd/.cld/.hdb/.hsb/.ndb/.ldb), files or dirs, comma separated")
		procsFlag = fs.Bool("procs", false, "scan the images of all running processes")
		all       = fs.Bool("all", false, "scan every regular file, not only executables, libraries, scripts and modules")
		noPkg     = fs.Bool("no-packages", false, "skip package-manager integrity checks")
		quiet     = fs.Bool("q", false, "only print files with findings")
		quar      = fs.Bool("quarantine", false, "quarantine files that match intel, YARA or a ClamAV signature")
		stateDir  = fs.String("state-dir", defaultStateDir, "state directory (quarantine, intel cache)")
		workers   = fs.Int("workers", 4, "concurrent scanners")
		maxSize   = fs.Int64("max-size", 128<<20, "largest file to hash/YARA-scan (bytes)")
	)
	inf := addIntelFlags(fs)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch scan [flags] [PATH...]")
		fs.PrintDefaults()
	}
	first, more := parseSub(fs, args, "")
	var paths []string
	if first != "" {
		paths = append([]string{first}, more...)
	}
	if len(paths) == 0 && !*procsFlag {
		fs.Usage()
		return errors.New("nothing to scan: give paths or -procs")
	}
	icfg, err := inf.config(*stateDir)
	if err != nil {
		return err
	}
	mgr := intel.NewManager(icfg)
	if mgr.Enabled() {
		if err := mgr.Rebuild(); err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
	}
	yr, err := loadYara(splitList(*yaraPaths), mgr.Store().Yara)
	if err != nil {
		return err
	}
	for _, s := range yr.Skipped() {
		fmt.Fprintln(os.Stderr, "warning: YARA rule skipped:", s)
	}
	var q *response.Quarantine
	if *quar {
		if q, err = response.OpenQuarantine(filepath.Join(*stateDir, "quarantine")); err != nil {
			return err
		}
	}
	clamDB, err := loadClam(splitList(*clamPaths))
	if err != nil {
		return err
	}
	if clamDB != nil {
		st := clamDB.Stats()
		fmt.Fprintf(os.Stderr, "clamav: %d signatures (%d checksums, %d for contents) from %d file(s)\n",
			clamDB.Len(), st.MD5+st.SHA1+st.SHA256, st.Body+st.Logical, st.Files)
	}
	s := scan.New(scan.Config{Workers: *workers, MaxSize: *maxSize, Intel: mgr.Store, Yara: yr, Clam: clamDB, Packages: !*noPkg})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var scanned, flagged int
	report := func(r scan.Result) {
		alerts := scan.Findings(r)
		mu.Lock()
		defer mu.Unlock()
		scanned++
		if len(alerts) > 0 {
			flagged++
		}
		if *quiet && len(alerts) == 0 {
			return
		}
		if *jsonOut {
			type finding struct {
				Rule     string          `json:"rule"`
				Severity detect.Severity `json:"severity"`
				Message  string          `json:"message"`
			}
			var fs []finding
			for _, a := range alerts {
				sev := a.Meta.Severity
				if a.Finding.Severity != 0 {
					sev = a.Finding.Severity
				}
				fs = append(fs, finding{a.Meta.ID, sev, a.Finding.Message})
			}
			b, _ := json.Marshal(struct {
				scan.Result
				Findings []finding `json:"findings,omitempty"`
			}{r, fs})
			fmt.Println(string(b))
		} else {
			status := "clean"
			if len(alerts) > 0 {
				status = "FLAGGED"
			} else if r.Err != "" {
				status = "error: " + r.Err
			}
			pkg := ""
			if r.Pkg.State != "" {
				pkg = " [" + string(r.Pkg.State)
				if r.Pkg.Package != "" {
					pkg += " " + r.Pkg.Package
				}
				pkg += "]"
			}
			who := ""
			if r.PID != 0 {
				who = fmt.Sprintf(" pid=%d(%s)", r.PID, r.Comm)
			}
			fmt.Printf("%-8s %s%s%s\n", status, r.Path, who, pkg)
			for _, a := range alerts {
				sev := a.Meta.Severity
				if a.Finding.Severity != 0 {
					sev = a.Finding.Severity
				}
				fmt.Printf("         %-9s %s: %s\n", sev, a.Meta.ID, a.Finding.Message)
			}
		}
		if q != nil && r.Malicious() && r.Pkg.State != scan.PkgVerified && r.Reason != "sweep" {
			if e, err := q.Add(r.Path, "scan", "manual scan"); err != nil {
				fmt.Fprintf(os.Stderr, "quarantine %s: %v\n", r.Path, err)
			} else {
				fmt.Printf("         quarantined as %s\n", e.ID)
			}
		}
	}
	s.Start(ctx, report)
	if *procsFlag {
		s.Sweep(ctx, os.Getpid())
	}
	var errs []error
	for _, root := range paths {
		err := filepath.WalkDir(root, func(path string, d iofs.DirEntry, err error) error {
			if err != nil {
				errs = append(errs, err)
				return nil
			}
			if d.IsDir() {
				if path != root && (path == "/proc" || path == "/sys" || path == "/dev" || path == "/run") {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || (!*all && !interesting(path, d)) {
				return nil
			}
			s.SubmitPath(path)
			return nil
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	s.Drain()
	cancel()
	s.Wait()
	fmt.Fprintf(os.Stderr, "scanned %d file(s), %d flagged\n", scanned, flagged)
	if len(errs) > 0 {
		fmt.Fprintf(os.Stderr, "%d error(s), first: %v\n", len(errs), errs[0])
	}
	if flagged > 0 {
		os.Exit(2)
	}
	return nil
}

// interesting selects executables, libraries, scripts and kernel modules.
func interesting(path string, d iofs.DirEntry) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".so", ".ko", ".sh", ".py", ".pl", ".php", ".jsp", ".elf", ".bin", ".rb", ".js", ".ps1":
		return true
	}
	if strings.Contains(filepath.Base(path), ".so.") {
		return true
	}
	info, err := d.Info()
	return err == nil && info.Mode()&0o111 != 0
}

// ------------------------------------------------------------- quarantine

func runQuarantine(args []string) error {
	fs := flag.NewFlagSet("quarantine", flag.ExitOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory")
	to := fs.String("to", "", "restore to this path instead of the original")
	jsonOut := fs.Bool("json", false, "JSON output for list")
	reason := fs.String("reason", "manual", "reason recorded with add")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch quarantine [flags] list | add PATH | restore ID | delete ID")
		fs.PrintDefaults()
	}
	sub, pos := parseSub(fs, args, "list")
	q, err := response.OpenQuarantine(filepath.Join(*stateDir, "quarantine"))
	if err != nil {
		return err
	}
	need := func() (string, error) {
		if len(pos) != 1 {
			fs.Usage()
			return "", fmt.Errorf("%s needs exactly one argument", sub)
		}
		return pos[0], nil
	}
	switch sub {
	case "list", "ls":
		list, err := q.List()
		if err != nil {
			return err
		}
		if *jsonOut {
			return json.NewEncoder(os.Stdout).Encode(list)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tTIME\tSIZE\tSHA256\tPATH\tREASON")
		for _, e := range list {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%.16s…\t%s\t%s\n", e.ID, e.Time.Local().Format(time.DateTime), e.Size, e.SHA256, e.Path, e.Reason)
		}
		return tw.Flush()
	case "add":
		path, err := need()
		if err != nil {
			return err
		}
		e, err := q.Add(path, *reason, "cli")
		if err != nil {
			return err
		}
		fmt.Printf("quarantined %s as %s (sha256 %s)\n", e.Path, e.ID, e.SHA256)
	case "restore":
		id, err := need()
		if err != nil {
			return err
		}
		e, err := q.Restore(id, *to)
		if err != nil {
			return err
		}
		dst := e.Path
		if *to != "" {
			dst = *to
		}
		fmt.Printf("restored %s to %s\n", id, dst)
	case "delete", "rm":
		id, err := need()
		if err != nil {
			return err
		}
		if err := q.Delete(id); err != nil {
			return err
		}
		fmt.Printf("deleted %s\n", id)
	default:
		fs.Usage()
		return fmt.Errorf("unknown quarantine command %q", sub)
	}
	return nil
}

// ------------------------------------------------------------------ block

func runBlock(args []string) error {
	fs := flag.NewFlagSet("block", flag.ExitOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory")
	path := fs.String("path", "", "executable path to block (resolved to its inode by the running monitor)")
	hash := fs.String("sha256", "", "SHA-256 of an executable to block wherever it appears")
	hashOf := fs.Bool("hash", false, "with -path: block the file's SHA-256 too (survives copies/renames)")
	reason := fs.String("reason", "manual", "reason")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch block [flags] list | add (-path P | -sha256 H) | remove PATH|SHA256 | export FILE | import FILE")
		fs.PrintDefaults()
	}
	sub, pos := parseSub(fs, args, "list")
	bl, err := response.OpenBlocklist(filepath.Join(*stateDir, "blocklist.json"))
	if err != nil {
		return err
	}
	switch sub {
	case "list", "ls":
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ADDED\tPATH\tSHA256\tREASON")
		for _, e := range bl.Entries() {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Added.Local().Format(time.DateTime), e.Path, e.SHA256, e.Reason)
		}
		return tw.Flush()
	case "add":
		e := response.BlockEntry{Path: *path, SHA256: *hash, Reason: *reason}
		if e.Path != "" {
			abs, err := filepath.Abs(e.Path)
			if err != nil {
				return err
			}
			e.Path = abs
			if *hashOf {
				f, err := os.Open(abs)
				if err != nil {
					return err
				}
				d, err := scan.HashReader(f)
				f.Close()
				if err != nil {
					return err
				}
				e.SHA256 = d.SHA256
			}
		}
		if err := bl.Add(e); err != nil {
			return err
		}
		fmt.Println("blocked; a running monitor applies the change within 10s")
	case "remove", "rm":
		if len(pos) != 1 {
			fs.Usage()
			return errors.New("remove needs a path or sha256")
		}
		n, err := bl.Remove(pos[0])
		if err != nil {
			return err
		}
		fmt.Printf("removed %d entr(ies)\n", n)
	case "export":
		if len(pos) != 1 {
			fs.Usage()
			return errors.New("export needs a destination file")
		}
		entries := bl.Entries()
		b, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(pos[0], append(b, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Printf("exported %d entr(ies) to %s\n", len(entries), pos[0])
	case "import":
		if len(pos) != 1 {
			fs.Usage()
			return errors.New("import needs a source file")
		}
		entries, err := parseBlockImport(pos[0])
		if err != nil {
			return err
		}
		added := 0
		for _, e := range entries {
			if e.Reason == "" {
				e.Reason = "imported"
			}
			if err := bl.Add(e); err != nil {
				return fmt.Errorf("import %s: %w", nonEmpty(e.SHA256, e.Path), err)
			}
			added++
		}
		fmt.Printf("imported %d entr(ies); a running monitor applies the change within 10s\n", added)
	default:
		fs.Usage()
		return fmt.Errorf("unknown block command %q", sub)
	}
	return nil
}

// parseBlockImport reads a blocklist import file. It accepts either the JSON
// array written by "block export", or a plain list with one value per line: a
// 64-hex SHA-256, or an absolute path (blank lines and '#' comments ignored).
func parseBlockImport(path string) ([]response.BlockEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(b))
	if strings.HasPrefix(trimmed, "[") {
		var entries []response.BlockEntry
		if err := json.Unmarshal(b, &entries); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		return entries, nil
	}
	var entries []response.BlockEntry
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if isSHA256(line) {
			entries = append(entries, response.BlockEntry{SHA256: strings.ToLower(line)})
		} else if filepath.IsAbs(line) {
			entries = append(entries, response.BlockEntry{Path: line})
		} else {
			return nil, fmt.Errorf("parse %s: %q is neither a SHA-256 nor an absolute path", path, line)
		}
	}
	return entries, nil
}

// isSHA256 reports whether s is 64 hex characters.
func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ------------------------------------------------------------- exclusions

// excludeCommand returns the command line that adds a suggestion. The names in
// it may be chosen by a hostile process, so they are quoted for the shell.
func excludeCommand(c suggest.Candidate) string {
	cmd := "perch exclude add"
	add := func(name, v string) {
		if v == "" {
			return
		}
		if strings.ContainsFunc(v, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_-./:,@+", r)
		}) {
			v = "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
		}
		cmd += " -" + name + " " + v
	}
	add("rule", c.Rule)
	add("exe", c.Exe)
	if c.Exe == "" {
		add("comm", c.Comm)
	}
	add("parent", strings.Join(c.Parent, ","))
	add("container", c.Container)
	return cmd
}

func runExclude(args []string) error {
	fs := flag.NewFlagSet("exclude", flag.ExitOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory")
	file := fs.String("file", "", "exclusions YAML file (default <state-dir>/exclusions.yml)")
	id := fs.String("id", "", "label for the exclusion (add/remove)")
	reason := fs.String("reason", "", "why this is excluded (add)")
	typeF := fs.String("type", "", "signature = matches of the signatures given with -signature, in files and memory; memory = do not scan the memory of these programs; empty = alerts")
	sigF := fs.String("signature", "", "names of YARA rules or ClamAV signatures, comma separated; globs ok (implies -type signature)")
	rulesF := fs.String("rule", "", "rule IDs to exclude, comma separated; globs ok (e.g. EXEC_FROM_TMP,SELF_*)")
	commF := fs.String("comm", "", "process comm(s), comma separated; globs ok")
	exeF := fs.String("exe", "", "executable/image path(s), comma separated; globs ok (e.g. /opt/app/*)")
	cmdF := fs.String("cmdline", "", "command-line substring(s), comma separated")
	uidF := fs.String("uid", "", "uid(s), comma separated")
	parentF := fs.String("parent", "", "name(s) or path(s) of the process that started it (its direct parent), comma separated; globs ok (e.g. make,/opt/ci/*)")
	ctF := fs.String("container", "", "container ID(s), name(s) or image(s), comma separated; globs ok, '*' = any. Without it, -exe and a -parent path cover only the host")
	tlFile := fs.String("timeline", "", "timeline NDJSON to analyse for suggestions (default <state-dir>/timeline.ndjson)")
	minN := fs.Int("min", 25, "with suggest: minimum repeat count to propose an exclusion")
	groupMin := fs.Int("group-min", 3, "with bundle: minimum exclusions sharing a prefix to propose consolidation")
	apply := fs.Bool("apply", false, "with suggest/bundle: write the proposed change to the file")
	clearSug := fs.Bool("clear", false, "with suggest: clear the listed suggestions so they stop appearing")
	resetSug := fs.Bool("reset", false, "with suggest: forget all previously cleared suggestions")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch exclude [flags] list | add [matchers] | remove ID|INDEX | test [matchers] | suggest [-min N] [-apply|-clear|-reset] | bundle [-group-min N] [-apply]")
		fmt.Fprintln(os.Stderr, "matchers: -signature -rule -comm -exe -cmdline -uid -parent -container (an alert matches when every set matcher matches)")
		fs.PrintDefaults()
	}
	sub, pos := parseSub(fs, args, "list")

	path := *file
	if path == "" {
		path = filepath.Join(*stateDir, "exclusions.yml")
	}
	set, err := exclude.Load(path)
	if err != nil {
		return err
	}

	build := func() (exclude.Exclusion, error) {
		uids, err := parseU32List(*uidF)
		if err != nil {
			return exclude.Exclusion{}, fmt.Errorf("uid: %w", err)
		}
		kind := *typeF
		if kind == "" && *sigF != "" {
			kind = exclude.TypeSignature
		}
		return exclude.Exclusion{
			ID: *id, Reason: *reason, Type: kind, Signatures: splitList(*sigF),
			Rules: splitList(*rulesF), Comm: splitList(*commF), Exe: splitList(*exeF),
			Cmdline: splitList(*cmdF), UID: uids, Parent: splitList(*parentF), Container: splitList(*ctF),
		}, nil
	}

	switch sub {
	case "list", "ls":
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "#\tID\tTYPE\tSIGNATURES\tRULES\tCOMM\tEXE\tCMDLINE\tUID\tPARENT\tCONTAINER\tREASON")
		for i, e := range set.List() {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", i, dash(e.ID),
				cmp.Or(e.Type, "alert"), join(e.Signatures),
				join(e.Rules), join(e.Comm), join(e.Exe), join(e.Cmdline),
				joinU32(e.UID), join(e.Parent), join(e.Container), dash(e.Reason))
		}
		return tw.Flush()

	case "add":
		e, err := build()
		if err != nil {
			return err
		}
		if err := e.Validate(); err != nil {
			return err
		}
		e.Added = time.Now()
		items := append(set.List(), e)
		if err := exclude.Save(path, items); err != nil {
			return err
		}
		fmt.Printf("added exclusion (%d total); a running monitor applies it within 10s\n", len(items))

	case "remove", "rm":
		if len(pos) != 1 {
			fs.Usage()
			return errors.New("remove needs an ID or an index")
		}
		items := set.List()
		var kept []exclude.Exclusion
		removed := 0
		var what string
		if idx, err := strconv.Atoi(pos[0]); err == nil {
			// Positional is a numeric list index.
			what = "index " + pos[0]
			if idx < 0 || idx >= len(items) {
				return fmt.Errorf("index %d out of range (0..%d)", idx, len(items)-1)
			}
			for i, e := range items {
				if i == idx {
					removed++
					continue
				}
				kept = append(kept, e)
			}
		} else {
			// Positional is an exclusion ID.
			what = "id " + pos[0]
			for _, e := range items {
				if e.ID != "" && e.ID == pos[0] {
					removed++
					continue
				}
				kept = append(kept, e)
			}
		}
		if removed == 0 {
			return fmt.Errorf("no exclusion matched %s", what)
		}
		if err := exclude.Save(path, kept); err != nil {
			return err
		}
		fmt.Printf("removed %d exclusion(s)\n", removed)

	case "test":
		e, err := build()
		if err != nil {
			return err
		}
		var uid uint32
		if len(e.UID) > 0 {
			uid = e.UID[0]
		}
		subj := exclude.Subject{Rule: first(e.Rules), Signature: first(e.Signatures), Comm: first(e.Comm), Exe: first(e.Exe), Cmdline: first(e.Cmdline), UID: uid}
		if e.Type == exclude.TypeMemory {
			subj.Rule = scan.MetaMemory.ID
		}
		if p := first(e.Parent); strings.Contains(p, "/") {
			subj.ParentExe = p
		} else {
			subj.ParentComm = p
		}
		if c := first(e.Container); c != "" {
			subj.Container = &event.Containment{ID: c, Name: c, Image: c, Verified: true}
			if uid, rest, ok := exclude.UserContainer(c); ok {
				subj.Container = &event.Containment{ID: rest, Name: rest, Image: rest, Owner: uid}
			}
		}
		if ok, by := set.Match(subj); ok {
			fmt.Printf("EXCLUDED by: %s\n", by)
		} else {
			fmt.Println("not excluded")
		}

	case "suggest":
		if *apply && *clearSug {
			return errors.New("give -apply or -clear, not both")
		}
		dismissedPath := filepath.Join(filepath.Dir(path), "suggest-dismissed.json")
		dis, err := suggest.LoadDismissed(dismissedPath)
		if err != nil {
			return fmt.Errorf("read cleared suggestions %s: %w", dismissedPath, err)
		}
		if *resetSug {
			n := dis.Len()
			if err := suggest.SaveDismissed(dismissedPath, nil); err != nil {
				return err
			}
			fmt.Printf("forgot %d cleared suggestion(s); they can be suggested again\n", n)
			return nil
		}
		tlPath := *tlFile
		if tlPath == "" {
			tlPath = filepath.Join(*stateDir, "timeline.ndjson")
		}
		cands, err := suggest.FromTimeline(tlPath, *minN, set, dis)
		if err != nil {
			return fmt.Errorf("read timeline %s: %w (enable -timeline on the monitor first)", tlPath, err)
		}
		if len(cands) == 0 {
			cleared := ""
			if dis.Len() > 0 {
				cleared = fmt.Sprintf(" (%d cleared; `exclude suggest -reset` to restore)", dis.Len())
			}
			fmt.Printf("no exclusion suggestions: no non-malware rule fired >= %d times for one program in %s%s\n", *minN, tlPath, cleared)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RULE\tPROGRAM\tPARENT\tCOUNT\tFIRST\tLAST")
		for _, c := range cands {
			prog := c.Exe
			if prog == "" {
				prog = "comm:" + c.Comm
			}
			if c.Container != "" {
				prog += " in " + c.Container
			}
			if len(c.Members) > 0 {
				prog = fmt.Sprintf("%s (%d paths)", prog, len(c.Members))
			}
			parent := strings.Join(c.Parent, ", ")
			if parent == "" {
				parent = "any"
				if c.Parents > 0 {
					parent = fmt.Sprintf("any (%d seen)", c.Parents)
				}
			} else if c.Other > 0 {
				parent += fmt.Sprintf(" (not %d alerts from others)", c.Other)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", c.Rule, prog, parent, c.Count,
				c.First.Format("2006-01-02 15:04"), c.Last.Format("2006-01-02 15:04"))
		}
		tw.Flush()
		if *clearSug {
			n := 0
			for _, c := range cands {
				if dis.Add(c) {
					n++
				}
			}
			if err := suggest.SaveDismissed(dismissedPath, dis); err != nil {
				return err
			}
			fmt.Printf("\ncleared %d suggestion(s); they will no longer appear (`exclude suggest -reset` to restore)\n", n)
			return nil
		}
		if !*apply {
			fmt.Printf("\n%d suggestion(s). Review, then re-run with -apply to add them, -clear to dismiss them, or craft your own with `exclude add`.\n", len(cands))
			return nil
		}
		items := set.List()
		for _, c := range cands {
			items = append(items, c.Exclusion())
		}
		if err := exclude.Save(path, items); err != nil {
			return err
		}
		fmt.Printf("\napplied %d suggested exclusion(s) to %s (%d total); a running monitor picks them up within 10s\n", len(cands), path, len(items))

	case "bundle", "consolidate":
		items := set.List()
		bundles := suggest.BundleExclusions(items, *groupMin)
		if len(bundles) == 0 {
			fmt.Printf("no consolidation suggestions: no %d+ path exclusions share a specific-enough directory\n", *groupMin)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "BUNDLE INTO\tRULES\tREPLACES\tMEMBERS")
		for _, b := range bundles {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", b.Pattern, join(b.Rules), b.Count, strings.Join(b.Members, " "))
		}
		tw.Flush()
		if !*apply {
			fmt.Printf("\n%d consolidation(s). Review, then re-run with -apply. Each replaces the listed exclusions with one prefix; it never widens into a shared directory.\n", len(bundles))
			return nil
		}
		// Apply non-overlapping bundles: an exclusion consumed by one bundle is
		// not touched by another (rare, but an exe-multi-pattern entry could
		// qualify for two anchors).
		consumed := map[int]bool{}
		var added []exclude.Exclusion
		applied := 0
		for _, b := range bundles {
			overlap := false
			for _, i := range b.Indexes {
				if consumed[i] {
					overlap = true
					break
				}
			}
			if overlap {
				continue
			}
			for _, i := range b.Indexes {
				consumed[i] = true
			}
			ex := b.Exclusion()
			ex.Added = time.Now()
			added = append(added, ex)
			applied++
		}
		kept := make([]exclude.Exclusion, 0, len(items))
		for i, e := range items {
			if !consumed[i] {
				kept = append(kept, e)
			}
		}
		kept = append(kept, added...)
		if err := exclude.Save(path, kept); err != nil {
			return err
		}
		fmt.Printf("\napplied %d consolidation(s): replaced %d exclusions with %d prefix exclusion(s) (%d total); a running monitor picks them up within 10s\n",
			applied, len(consumed), applied, len(kept))

	default:
		fs.Usage()
		return fmt.Errorf("unknown exclude command %q", sub)
	}
	return nil
}

func parseU32List(s string) ([]uint32, error) {
	var out []uint32
	for _, p := range splitList(s) {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func join(ss []string) string {
	if len(ss) == 0 {
		return "-"
	}
	return strings.Join(ss, "|")
}

func joinU32(xs []uint32) string {
	if len(xs) == 0 {
		return "-"
	}
	var ss []string
	for _, x := range xs {
		ss = append(ss, strconv.FormatUint(uint64(x), 10))
	}
	return strings.Join(ss, "|")
}

func first(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	return ss[0]
}

// ------------------------------------------------------------------ intel

func runIntel(args []string) error {
	fs := flag.NewFlagSet("intel", flag.ExitOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory (feed cache)")
	inf := addIntelFlags(fs)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch intel [flags] update | stats | lookup VALUE...")
		fs.PrintDefaults()
	}
	sub, pos := parseSub(fs, args, "stats")
	icfg, err := inf.config(*stateDir)
	if err != nil {
		return err
	}
	m := intel.NewManager(icfg)
	if !m.Enabled() {
		return errors.New("no intel source: use -intel, -intel-url, -otx-key-file or OTX_API_KEY")
	}
	switch sub {
	case "update":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		err := m.Update(ctx)
		printIntelStats(m.Store())
		return err
	case "stats":
		err := m.Rebuild()
		printIntelStats(m.Store())
		return err
	case "lookup":
		if err := m.Rebuild(); err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
		st := m.Store()
		found := false
		for _, v := range pos {
			var ms []*intel.Indicator
			switch intel.Classify(v) {
			case intel.KindIP:
				ms = st.MatchIP(netip.MustParseAddr(strings.Split(v, "/")[0]))
			case intel.KindDomain:
				ms = st.MatchDomain(v)
			case intel.KindURL:
				ms = st.MatchURL(v)
			case intel.KindMD5, intel.KindSHA1, intel.KindSHA256:
				ms = st.MatchHash(v)
			default:
				fmt.Printf("%s: not an IP, domain, URL or hash\n", v)
				continue
			}
			if len(ms) == 0 {
				fmt.Printf("%s: no match\n", v)
				continue
			}
			found = true
			for _, i := range ms {
				fmt.Printf("%s: %s %s source=%s report=%q tags=%v mitre=%v\n", v, i.Kind, i.Value, i.Source, i.Ref, i.Tags, i.MITRE)
			}
		}
		if found {
			os.Exit(2)
		}
	default:
		fs.Usage()
		return fmt.Errorf("unknown intel command %q", sub)
	}
	return nil
}

func printIntelStats(s *intel.Store) {
	counts := s.Counts()
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, string(k))
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Printf("%-8s %d\n", k, counts[intel.Kind(k)])
	}
	fmt.Printf("%-8s %d\n", "yara", len(s.Yara))
	fmt.Printf("%-8s %d\n", "total", s.Len())
}

// ----------------------------------------------------------------- clamav

func runClamav(args []string) error {
	fs := flag.NewFlagSet("clamav", flag.ExitOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "state directory (ClamAV DBs live in <state-dir>/clamav)")
	dir := fs.String("dir", "", "ClamAV database directory (default <state-dir>/clamav)")
	mirror := fs.String("mirror", clamav.DefaultMirror, "database mirror base URL")
	dbList := fs.String("db", strings.Join(clamav.DefaultDBs, ","), "databases to fetch (comma separated)")
	ua := fs.String("user-agent", clamav.DefaultUserAgent, "HTTP User-Agent (the ClamAV CDN rejects unknown agents)")
	skipVerify := fs.Bool("skip-verify", false, "do not cryptographically verify downloaded CVDs (body MD5 + RSA signature); verification is on by default")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch clamav [flags] update | stats")
		fmt.Fprintln(os.Stderr, "  update  download/refresh ClamAV signature databases")
		fmt.Fprintln(os.Stderr, "  stats   load the local databases and report signature counts")
		fs.PrintDefaults()
	}
	sub, _ := parseSub(fs, args, "stats")
	dbDir := *dir
	if dbDir == "" {
		dbDir = filepath.Join(*stateDir, "clamav")
	}

	switch sub {
	case "update":
		up := &clamav.Updater{Mirror: *mirror, Dir: dbDir, DBs: splitList(*dbList), UserAgent: *ua, SkipVerify: *skipVerify}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		res, err := up.Run(ctx)
		if err != nil {
			return err
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(b))
		} else {
			for _, r := range res {
				switch {
				case r.Err != "":
					fmt.Printf("%-12s error: %s\n", r.Name, r.Err)
				case r.Unchanged:
					fmt.Printf("%-12s unchanged (version %d)\n", r.Name, r.Version)
				case r.Updated:
					verified := ""
					if r.Verified {
						verified = ", verified"
					}
					fmt.Printf("%-12s updated to version %d (%d bytes%s)\n", r.Name, r.Version, r.Bytes, verified)
				}
			}
		}
		var failed bool
		for _, r := range res {
			if r.Err != "" {
				failed = true
			}
		}
		db, lerr := clamav.Load(dbDir)
		if lerr == nil {
			st := db.Stats()
			fmt.Fprintf(os.Stderr, "loaded %d DB file(s): md5=%d sha1=%d sha256=%d body=%d logical=%d allow=%d not used=%d\n",
				st.Files, st.MD5, st.SHA1, st.SHA256, st.Body, st.Logical, st.Allow, st.Other+st.Skipped)
			fmt.Fprintf(os.Stderr, "use: perch run -clamav %s   (or: scan -clamav %s PATH)\n", dbDir, dbDir)
		}
		if failed {
			return errors.New("one or more databases failed to download")
		}
		return nil

	case "stats", "info":
		db, err := clamav.Load(dbDir)
		if err != nil {
			return fmt.Errorf("load %s: %w", dbDir, err)
		}
		st := db.Stats()
		if *jsonOut {
			b, _ := json.MarshalIndent(st, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Printf("directory   %s\n", dbDir)
		fmt.Printf("db files    %d\n", st.Files)
		fmt.Printf("md5 sigs    %d\n", st.MD5)
		fmt.Printf("sha1 sigs   %d\n", st.SHA1)
		fmt.Printf("sha256 sigs %d\n", st.SHA256)
		fmt.Printf("allowlist   %d\n", st.Allow)
		fmt.Printf("body sigs   %d\n", st.Body)
		fmt.Printf("logical     %d\n", st.Logical)
		fmt.Printf("not used    %d  (for file types perch does not examine)\n", st.Other)
		fmt.Printf("skipped     %d  (of a kind perch does not support)\n", st.Skipped)
		fmt.Printf("matchable   %d\n", db.Len())
		return nil

	default:
		fs.Usage()
		return fmt.Errorf("unknown clamav command %q", sub)
	}
}

// ------------------------------------------------------------------ deps

func runDeps(args []string) error {
	fs := flag.NewFlagSet("deps", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit the full inventory as JSON")
	noImages := fs.Bool("no-images", false, "skip container image runtimes (packages only)")
	noCrictl := fs.Bool("no-crictl", false, "skip the crictl (CRI/Kubernetes) image source")
	noContainerd := fs.Bool("no-containerd", false, "skip the containerd (ctr) image source")
	vuln := fs.Bool("vuln", false, "scan images for known vulnerabilities against the offline OSV index (run 'perch vulndb sync' first); uses trivy for the image SBOM when present, else a pure-Go socket reader")
	vulnHost := fs.Bool("vuln-host", false, "with -vuln, also scan the host package database (always pure-Go)")
	native := fs.Bool("native", false, "with -vuln, force pure-Go image extraction over the container socket instead of using trivy for the SBOM (OSV is always the matcher)")
	vulndbDir := fs.String("vulndb", defaultVulnDBDir(), "offline OSV index directory (built by 'perch vulndb sync')")
	trivyPath := fs.String("trivy-path", "", "path to the trivy binary (default: 'trivy' on PATH)")
	allowPull := fs.Bool("pull", false, "with -vuln, let trivy's SBOM step pull an image from a remote registry when absent locally (default: scan only local images)")
	lockfiles := fs.String("lockfiles", "", "also scan language dependency lockfiles (package-lock.json, requirements.txt, go.sum) under this directory against the offline OSV index")
	compose := fs.String("compose", "", "discover docker-compose files under this directory and scan each service passively: its build-context lockfiles and any already-local image it references (never builds or pulls)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch deps [-json] [-no-images] [-no-crictl] [-no-containerd] [-vuln [-vuln-host] [-native]]")
		fmt.Fprintln(os.Stderr, "inventory installed system packages (dpkg/rpm/apk/pacman) and container images (docker/podman/containerd/cri)")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	timeout := 30 * time.Second
	if *vuln || *compose != "" {
		timeout = 20 * time.Minute // image SBOM extraction can be slow
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	inv := deps.Collect(ctx, deps.Options{DisableCrictl: *noCrictl, DisableContainerd: *noContainerd})
	if *noImages {
		inv.Images = nil
		kept := inv.Sources[:0]
		for _, s := range inv.Sources {
			if s.Kind != "images" {
				kept = append(kept, s)
			}
		}
		inv.Sources = kept
	}

	if *vuln || *compose != "" {
		// OSV is always the matcher. trivy, when present, is used only as an
		// SBOM producer for images; -native forces perch's pure-Go image
		// extraction instead. -compose adds passive compose-service scanning.
		so := deps.ScanOptions{
			ScanHost:    *vulnHost,
			CacheDir:    *vulndbDir,
			Native:      *native,
			TrivyPath:   *trivyPath,
			AllowPull:   *allowPull,
			ComposeRoot: *compose,
		}
		rep := deps.Scan(ctx, inv, so)
		inv.Vulns = &rep
	}

	if *lockfiles != "" {
		idx, err := deps.LoadOSV(*vulndbDir)
		if err != nil {
			return fmt.Errorf("lockfile scan needs the offline OSV index — run 'perch vulndb sync -ecosystems npm,PyPI,Go': %w", err)
		}
		pkgs, err := deps.ScanLockfiles(*lockfiles)
		if err != nil {
			return err
		}
		reports := deps.MatchLockPackages(idx, pkgs)
		if inv.Vulns == nil {
			inv.Vulns = &deps.VulnReport{Scanner: "osv-lockfiles", Available: true, ScannedAt: time.Now()}
		}
		inv.Vulns.Targets = append(inv.Vulns.Targets, reports...)
		// Recompute the top-level severity summary across all targets.
		sum := map[string]int{}
		for _, t := range inv.Vulns.Targets {
			for sev, n := range t.Summary {
				sum[sev] += n
			}
		}
		inv.Vulns.Summary = sum
		fmt.Fprintf(os.Stderr, "scanned %d lockfile dependency pin(s) under %s\n", len(pkgs), *lockfiles)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(inv)
	}

	fmt.Printf("dependency inventory @ %s\n", inv.Collected.Format("2006-01-02 15:04:05"))
	fmt.Println("\nsources:")
	stw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(stw, "  SOURCE\tKIND\tCOUNT\tNOTE")
	for _, s := range inv.Sources {
		note := "ok"
		if s.Err != "" {
			note = "error: " + s.Err
		}
		fmt.Fprintf(stw, "  %s\t%s\t%d\t%s\n", s.Name, s.Kind, s.Count, note)
	}
	stw.Flush()

	fmt.Printf("\npackages (%d):\n", len(inv.Packages))
	ptw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(ptw, "  MANAGER\tNAME\tVERSION\tARCH")
	for _, p := range inv.Packages {
		fmt.Fprintf(ptw, "  %s\t%s\t%s\t%s\n", p.Manager, p.Name, dash(p.Version), dash(p.Arch))
	}
	ptw.Flush()

	fmt.Printf("\nimages (%d):\n", len(inv.Images))
	itw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(itw, "  RUNTIME\tIMAGE\tID\tSIZE\tCTRS")
	for _, im := range inv.Images {
		ref := im.Repository
		if ref == "" {
			ref = "<none>"
		}
		if im.Tag != "" {
			ref += ":" + im.Tag
		}
		fmt.Fprintf(itw, "  %s\t%s\t%s\t%s\t%d\n", im.Runtime, ref, dash(im.ID), humanSize(im.Size), im.Containers)
	}
	itw.Flush()

	if inv.Vulns != nil {
		printVulns(inv.Vulns)
	}
	return nil
}

// runBrowser reports the web addresses visited by the machine's users, read
// from the browsers' own history databases.
func runBrowser(args []string) error {
	fs := flag.NewFlagSet("browser", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit the full report as JSON")
	domains := fs.Bool("domains", false, "aggregate by domain instead of listing individual URLs")
	user := fs.String("user", "", "only this user (comma-separated for several)")
	root := fs.String("root", "/", "filesystem root to read browser histories under")
	limit := fs.Int("limit", 50, "maximum rows to print (0 = all)")
	since := fs.Duration("since", 0, "only visits within this window (e.g. 24h, 168h); 0 = all")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch browser [-json] [-domains] [-user U] [-since DUR] [-limit N]")
		fmt.Fprintln(os.Stderr, "list the URLs visited from browsers (Chrome/Chromium/Edge/Brave/Vivaldi/Opera and Firefox), read from their on-disk history")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	opt := browser.Options{Root: *root, Users: splitList(*user)}
	if *since > 0 {
		opt.Since = time.Now().Add(-*since)
	}
	rep := browser.Collect(opt)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Printf("browsing history @ %s\n", rep.Collected.Format("2006-01-02 15:04:05"))
	fmt.Println("\nsources:")
	stw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(stw, "  BROWSER\tUSER\tPROFILE\tVISITS\tNOTE")
	for _, s := range rep.Sources {
		note := "ok"
		if !s.Available {
			note = "error: " + s.Err
		}
		fmt.Fprintf(stw, "  %s\t%s\t%s\t%d\t%s\n", s.Browser, dash(s.User), dash(s.Profile), s.Count, note)
	}
	stw.Flush()
	if len(rep.Sources) == 0 {
		fmt.Println("  (no browser history databases found)")
	}

	if *domains {
		doms := browser.ByDomain(rep.Visits)
		fmt.Printf("\ndomains (%d):\n", len(doms))
		dtw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(dtw, "  VISITS\tURLS\tLAST\tDOMAIN")
		for i, d := range doms {
			if *limit > 0 && i >= *limit {
				fmt.Fprintf(dtw, "  …\t\t\t(%d more)\n", len(doms)-i)
				break
			}
			fmt.Fprintf(dtw, "  %d\t%d\t%s\t%s\n", d.Visits, d.URLs, shortTime(d.LastVisit), d.Host)
		}
		dtw.Flush()
		return nil
	}

	fmt.Printf("\nvisits (%d%s):\n", len(rep.Visits), truncNote(rep.Truncated))
	vtw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(vtw, "  LAST\tVISITS\tBROWSER\tUSER\tURL")
	for i, v := range rep.Visits {
		if *limit > 0 && i >= *limit {
			fmt.Fprintf(vtw, "  …\t\t\t\t(%d more)\n", len(rep.Visits)-i)
			break
		}
		fmt.Fprintf(vtw, "  %s\t%d\t%s\t%s\t%s\n", shortTime(v.LastVisit), v.VisitCount, v.Browser, dash(v.User), truncStr(v.URL, 100))
	}
	vtw.Flush()
	return nil
}

func truncNote(t bool) string {
	if t {
		return ", capped"
	}
	return ""
}

func shortTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// printVulns renders a vulnerability scan report for the terminal.
func printVulns(rep *deps.VulnReport) {
	fmt.Printf("\nvulnerabilities (%s", rep.Scanner)
	if rep.Version != "" {
		fmt.Printf(", %s", rep.Version)
	}
	fmt.Println("):")
	if !rep.Available {
		fmt.Printf("  unavailable: %s\n", rep.Err)
		return
	}
	order := []string{"critical", "high", "medium", "low", "none", "unknown"}
	fmt.Print("  totals: ")
	parts := make([]string, 0, len(order))
	for _, s := range order {
		if n := rep.Summary[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", s, n))
		}
	}
	if len(parts) == 0 {
		fmt.Print("no known vulnerabilities")
	} else {
		fmt.Print(strings.Join(parts, "  "))
	}
	fmt.Println()
	if rep.Err != "" {
		fmt.Printf("  note: %s\n", rep.Err)
	}
	for _, t := range rep.Targets {
		fmt.Printf("\n  %s [%s]", t.Target, t.Kind)
		if t.Err != "" {
			fmt.Printf("  (error: %s)", t.Err)
		}
		fmt.Println()
		if len(t.Vulns) == 0 {
			fmt.Println("    none")
			continue
		}
		vtw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(vtw, "    SEVERITY\tID\tPACKAGE\tINSTALLED\tFIXED")
		shown := 0
		for _, v := range t.Vulns {
			if shown >= 50 {
				fmt.Fprintf(vtw, "    …\t(%d more)\t\t\t\n", len(t.Vulns)-shown)
				break
			}
			fmt.Fprintf(vtw, "    %s\t%s\t%s\t%s\t%s\n",
				strings.ToUpper(v.Severity), v.ID, v.Pkg, dash(v.Installed), dash(v.Fixed))
			shown++
		}
		vtw.Flush()
	}
}

// runVulnDB manages the embedded scanner's offline OSV vulnerability index.
func runVulnDB(args []string) error {
	// The subcommand verb comes first in the documented form
	// (`vulndb sync -dir X -ecosystems Y`). Go's flag package stops parsing at
	// the first non-flag token, so if the verb is left in the slice every flag
	// after it is silently ignored — which previously made `-dir`/`-ecosystems`
	// no-ops and sent every sync to the root-owned default dir. Lift the verb
	// out before parsing so the flags are honored wherever they appear.
	var verb string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		verb, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("vulndb", flag.ExitOnError)
	dir := fs.String("dir", defaultVulnDBDir(), "OSV index cache directory")
	ecos := fs.String("ecosystems", strings.Join(deps.DefaultOSVEcosystems, ","), "comma-separated OSV ecosystems to sync (e.g. Debian,Ubuntu,Alpine)")
	force := fs.Bool("force", false, "overwrite the local index even if an ecosystem's advisory count collapsed (regression guard against a poisoned/truncated download)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch vulndb sync|info [-dir DIR] [-ecosystems LIST] [-force]")
		fmt.Fprintln(os.Stderr, "manage the offline OSV database used by 'deps -vuln -native' and '-vuln-scan -vuln-native'")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if verb == "" {
		// Flags-first form (`vulndb -dir X sync`): the verb trails the flags and
		// is the first positional left after parsing.
		verb = fs.Arg(0)
	}

	switch verb {
	case "sync":
		var ecoList []string
		for _, e := range strings.Split(*ecos, ",") {
			if e = strings.TrimSpace(e); e != "" {
				ecoList = append(ecoList, e)
			}
		}
		fmt.Printf("syncing OSV ecosystems [%s] into %s (downloads tens to a few hundred MB; npm is the largest)…\n", strings.Join(ecoList, ", "), *dir)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		var opts []deps.SyncOption
		if *force {
			opts = append(opts, deps.ForceSync())
		}
		idx, err := deps.SyncOSV(ctx, *dir, ecoList, nil, opts...)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				return fmt.Errorf("cannot write the OSV index to %s: %w\n"+
					"  choose a writable location with -dir (e.g. -dir %s) or run as root",
					*dir, err, fallbackVulnDBDir())
			}
			return err
		}
		fmt.Printf("done: %d advisories across %s, synced %s\n",
			idx.Count, strings.Join(idx.Ecosystems, ","), idx.SyncedAt.Format("2006-01-02 15:04:05"))
		return nil
	case "info", "":
		idx, err := deps.LoadOSV(*dir)
		if err != nil {
			fmt.Printf("no OSV index at %s — run: perch vulndb sync\n", *dir)
			return nil
		}
		fmt.Printf("OSV index at %s\n  advisories: %d\n  ecosystems: %s\n  synced:     %s\n",
			*dir, idx.Count, strings.Join(idx.Ecosystems, ","), idx.SyncedAt.Format("2006-01-02 15:04:05"))
		return nil
	default:
		fs.Usage()
		return fmt.Errorf("unknown vulndb subcommand %q", verb)
	}
}

// humanSize renders a byte count as a compact human-readable string.
func humanSize(n int64) string {
	if n <= 0 {
		return "-"
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// ------------------------------------------------------------------ mitre

func runMitre(args []string) error {
	fs := flag.NewFlagSet("mitre", flag.ExitOnError)
	gaps := fs.Bool("gaps", false, "list uncovered techniques")
	layer := fs.String("layer", "", "write an ATT&CK Navigator layer (JSON) to this file ('-' = stdout)")
	name := fs.String("name", "perch coverage", "layer name")
	rf := addRuleFlags(fs)
	fs.Parse(args)
	set, err := rf.load()
	if err != nil {
		return err
	}
	var extra []detect.Rule
	for _, r := range set.Rules {
		extra = append(extra, r)
	}
	engine := detect.NewEngine(proc.NewTable(), detect.Options{NoBuiltin: *rf.noBuiltin, Extra: extra})
	metas := allMetas(engine, 1)
	metas = append(metas, intel.MetaHash)
	for _, r := range intel.Rules(intel.NewManager(intel.Config{})) {
		metas = append(metas, r.Meta())
	}
	var mr []mitre.Rule
	for _, m := range metas {
		mr = append(mr, mitre.Rule{ID: m.ID, Techniques: m.MITRE})
	}
	cov := mitre.Compute(mr)
	if *layer != "" {
		w := os.Stdout
		if *layer != "-" {
			f, err := os.Create(*layer)
			if err != nil {
				return err
			}
			defer f.Close()
			w = f
		}
		return cov.Layer(w, *name)
	}
	cov.Report(os.Stdout, *gaps)
	return nil
}

// runRules manages signed rule-pack provenance: keygen, sign, verify.
func runRules(args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: perch rules keygen|sign|verify")
		fmt.Fprintln(os.Stderr, "  keygen  generate an ed25519 signing keypair")
		fmt.Fprintln(os.Stderr, "  sign    hash a rule pack and write a signed manifest")
		fmt.Fprintln(os.Stderr, "  verify  check a rule pack against a signed manifest")
		return fmt.Errorf("missing subcommand")
	}
	switch args[0] {
	case "keygen":
		return runRulesKeygen(args[1:])
	case "sign":
		return runRulesSign(args[1:])
	case "verify":
		return runRulesVerify(args[1:])
	default:
		return fmt.Errorf("unknown rules subcommand %q", args[0])
	}
}

func runRulesKeygen(args []string) error {
	fs := flag.NewFlagSet("rules keygen", flag.ExitOnError)
	privOut := fs.String("priv", "", "write the private key (hex seed, 0600) here (default: stdout)")
	pubOut := fs.String("pub", "", "write the public key (hex) here (default: stderr)")
	fs.Parse(args)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privHex := hex.EncodeToString(priv.Seed())
	pubHex := hex.EncodeToString(pub)
	if *privOut != "" {
		if err := os.WriteFile(*privOut, []byte(privHex+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "private key written to %s (0600) — keep it secret and off the monitored host\n", *privOut)
	} else {
		fmt.Println(privHex)
	}
	if *pubOut != "" {
		if err := os.WriteFile(*pubOut, []byte(pubHex+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "public key written to %s — pass it to perch via -rules-pubkey\n", *pubOut)
	} else {
		fmt.Fprintf(os.Stderr, "public key: %s\n", pubHex)
	}
	return nil
}

func runRulesSign(args []string) error {
	fs := flag.NewFlagSet("rules sign", flag.ExitOnError)
	keyFile := fs.String("key", "", "ed25519 private-key file (hex seed, from 'rules keygen')")
	out := fs.String("out", "", "write the signed manifest here (default: <first-dir>/manifest.sig)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch rules sign -key PRIV [-out manifest.sig] <rule-dir|file>...")
	}
	fs.Parse(args)
	if *keyFile == "" || fs.NArg() == 0 {
		fs.Usage()
		return fmt.Errorf("need -key and at least one rule path")
	}
	keyData, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := rules.ParsePrivateKey(string(keyData))
	if err != nil {
		return err
	}
	paths := fs.Args()
	sm, err := rules.SignRules(paths, priv)
	if err != nil {
		return err
	}
	dest := *out
	if dest == "" {
		base := paths[0]
		if st, err := os.Stat(base); err == nil && !st.IsDir() {
			base = filepath.Dir(base)
		}
		dest = filepath.Join(base, "manifest.sig")
	}
	b, err := json.MarshalIndent(sm, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(dest, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %d rule file(s) → %s\n", len(sm.Manifest.Files), dest)
	return nil
}

func runRulesVerify(args []string) error {
	fs := flag.NewFlagSet("rules verify", flag.ExitOnError)
	pubFile := fs.String("pubkey", "", "ed25519 public-key file (hex)")
	manifest := fs.String("manifest", "", "signed manifest (default: <first-dir>/manifest.sig)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: perch rules verify -pubkey PUB [-manifest manifest.sig] <rule-dir|file>...")
	}
	fs.Parse(args)
	if *pubFile == "" || fs.NArg() == 0 {
		fs.Usage()
		return fmt.Errorf("need -pubkey and at least one rule path")
	}
	paths := fs.Args()
	if err := verifyRuleProvenance(paths, *pubFile, *manifest); err != nil {
		return err
	}
	fmt.Println("ok: rule pack matches the signed manifest")
	return nil
}
