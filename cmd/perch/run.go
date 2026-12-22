package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"

	"github.com/perch/perch/internal/attest"
	"github.com/perch/perch/internal/behavior"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/exclude"
	"github.com/perch/perch/internal/integrity"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/netmon"
	"github.com/perch/perch/internal/output"
	"github.com/perch/perch/internal/probe"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/response"
	"github.com/perch/perch/internal/rules"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/store"
	"github.com/perch/perch/internal/suggest"
	"github.com/perch/perch/internal/timeline"
)

func runMonitor(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var (
		jsonOut    = fs.Bool("json", false, "emit JSON lines instead of text")
		showEvents = fs.String("events", "", "raw event types to print: comma list of exec,exit,fork,net,file,syscall,enforce or 'all'")
		pidFilter  = fs.Uint("pid", 0, "only print raw events for this pid (alerts unaffected)")
		minSev     = fs.String("min-severity", "low", "minimum alert severity: info|low|medium|high|critical")
		disable    = fs.String("disable", "", "comma separated rule IDs to disable")
		dedup      = fs.Duration("dedup", time.Minute, "suppress repeated identical alerts within this window")
		statsEvery = fs.Duration("stats", 0, "print syscall statistics at this interval (0 = off)")
		top        = fs.Int("top", 8, "number of entries in statistics output")
		rateLimit  = fs.Float64("syscall-rate", 100000, "SYSCALL_FLOOD threshold in syscalls/sec per process (0 = off)")
		extraWatch = fs.String("watch", "", "extra syscalls to emit as events (comma separated names)")
		extraPaths = fs.String("paths", "", "extra sensitive path prefixes to monitor for any access (comma separated)")
		listRules  = fs.Bool("list-rules", false, "list detection rules and exit")
		validate   = fs.Bool("validate", false, "load and validate -rules/-sigma, then exit (no root needed)")
		listFields = fs.String("list-fields", "", "print the fields rules can match for an event type (exec|exit|fork|net|file|syscall|enforce|any) and exit")
		verbose    = fs.Bool("v", false, "verbose logging")

		stateDir    = fs.String("state-dir", defaultStateDir, "directory for quarantine, blocklist and intel cache")
		doScan      = fs.Bool("scan", true, "hash and inspect every executed image (intel hashes, YARA, package integrity, packers)")
		sweep       = fs.Bool("sweep", true, "scan the images of already running processes at startup")
		verifyPkgs  = fs.Bool("verify-packages", true, "check executed system binaries against the dpkg/rpm database")
		yaraPaths   = fs.String("yara", "", "YARA rule files or directories (comma separated; needs a -tags yara build)")
		clamavPaths = fs.String("clamav", "", "ClamAV hash-signature DBs — .hdb/.hsb or .cvd/.cld (comma-separated files or dirs)")
		scanWorkers = fs.Int("scan-workers", 2, "concurrent file scanners")
		scanMax     = fs.Int64("scan-max-size", 128<<20, "largest file (bytes) to hash/YARA-scan")
		scanExcl    = fs.String("scan-exclude", "", "path prefixes not to scan (comma separated)")

		respond    = fs.String("respond", "", "active responses to malicious images: comma list of kill,quarantine,block (off by default)")
		killRules  = fs.String("kill-on", "", "also kill processes that trigger these rule IDs (needs -respond kill)")
		respondSev = fs.String("respond-severity", "high", "minimum scanner verdict severity that triggers -respond")
		respExcl   = fs.String("respond-exclude", "", "path prefixes never killed/quarantined (comma separated)")
		protect    = fs.Bool("protect", false, "BPF LSM self-protection: deny signals, ptrace and writes to perch's process and files")
		enforce    = fs.Bool("enforce", true, "load the BPF LSM blocker when -respond block or a blocklist is used")

		integ      = fs.Bool("integrity", true, "periodic tamper checks: own files, canary, BPF programs, kprobes, taint, hidden modules/processes")
		integEvery = fs.Duration("integrity-interval", 30*time.Second, "interval of the integrity checks")
		imaOn      = fs.Bool("ima", true, "with -integrity, consume the kernel IMA measurement log to detect files re-measured with a changed hash (no-op where IMA is unavailable)")

		attestOn        = fs.Bool("attest", false, "emit a forward-secure, hash-chained heartbeat of perch's state to an out-of-band sink (dead-man's-switch: silence or divergence is the alarm)")
		attestEvery     = fs.Duration("attest-interval", time.Minute, "interval between heartbeat beats")
		attestSeedFile  = fs.String("attest-seed-file", "", "file with the hex heartbeat seed; if unset a seed is generated and logged once (copy it to the verifier)")
		attestSyslog    = fs.String("attest-syslog", "", "also send heartbeats to this remote syslog collector host:port over TLS")
		attestSyslogIns = fs.Bool("attest-syslog-insecure", false, "use plaintext TCP for -attest-syslog (trusted local relay only)")
		ctlPath         = fs.String("control", defaultControlSocket, "control socket for \"perch stop\" ('' = off)")

		exclFile     = fs.String("exclusions", "", "YAML exclusions (allowlist) file; suppresses matching alerts and response (default <state-dir>/exclusions.yml)")
		showExcluded = fs.Bool("show-excluded", false, "print the full detail of excluded alerts (they are otherwise shown as a one-line INFO false-positive marker)")

		behave          = fs.Bool("behavior", true, "behavioural analytics: learn a per-executable baseline and flag novel child processes and outbound ports")
		behaveState     = fs.String("behavior-state", "", "behavioural baseline file (default <state-dir>/behavior.json)")
		behaveMinObs    = fs.Uint64("behavior-min-obs", 30, "observations before a program's baseline is trusted (warm-up)")
		behaveMinAge    = fs.Duration("behavior-min-age", 15*time.Minute, "age before a program's baseline is trusted (warm-up)")
		behaveStallSpan = fs.Duration("behavior-stall-span", 0, "flag a program whose activity plateaus just below the maturity threshold for this long as possible slow-and-low evasion (0 = default MinAge*16; negative disables)")
		suggestExcl     = fs.Bool("suggest-exclusions", true, "log an exclusion suggestion when a non-malware rule repeatedly fires for the same program")
		suggestAfter    = fs.Int("suggest-threshold", 25, "alerts for the same (rule, program) before a suggestion is logged")

		tl         = fs.Bool("timeline", false, "record every event, alert and response to a durable timeline and serve a local web GUI")
		tlAddr     = fs.String("timeline-addr", "127.0.0.1:7117", "address for the timeline web GUI ('' = persist only, no GUI); bind to loopback only")
		tlDir      = fs.String("timeline-dir", "", "embedded database directory for the timeline (default <state-dir>/db/timeline); segments are gzip-compressed and rotated")
		tlFile     = fs.String("timeline-file", "", "legacy single-file NDJSON path instead of the database ('-' disables disk persistence); overrides -timeline-dir")
		tlCompress = fs.Bool("timeline-compress", false, "gzip the on-disk timeline (legacy file mode; also implied when -timeline-file ends in .gz)")
		tlMax      = fs.Int("timeline-max", 50000, "events kept in memory for the GUI (all are still written to the database)")
		tlMaxSize  = fs.Int64("timeline-max-size", 512<<20, "legacy file mode: rotate the timeline file past this many bytes (one .1 kept)")
		tlSegSize  = fs.Int64("timeline-segment-size", 16<<20, "database mode: seal and rotate a segment past this many (uncompressed) bytes")
		tlKeepGB   = fs.Int64("timeline-keep-bytes", 512<<20, "database mode: cap the total compressed size of retained segments; older segments are pruned")
		tlMaxAge   = fs.Duration("timeline-max-age", 0, "database mode: drop (or archive) segments whose newest record is older than this (0 = no age limit)")
		tlArchive  = fs.Bool("timeline-archive", false, "database mode: fold pruned segments into monthly .tar.gz archives instead of deleting them")

		vulnScan     = fs.Bool("vuln-scan", false, "periodically scan container images (and -vuln-scan-host packages) for known vulnerabilities; results persist and appear in the GUI")
		vulnScanHost = fs.Bool("vuln-scan-host", false, "also vulnerability-scan the host's own package database (with -vuln-scan)")
		vulnNative   = fs.Bool("vuln-native", false, "use the embedded OSV scanner (no trivy): extract image packages over the container socket and match an offline OSV index kept in <state-dir>/vulndb, synced automatically")
		vulnInterval = fs.Duration("vuln-interval", 6*time.Hour, "how often the background vulnerability scan runs")
		trivyPath    = fs.String("trivy-path", "", "path to the trivy binary (default: 'trivy' on PATH; ignored with -vuln-native)")
		vulnPull     = fs.Bool("vuln-allow-pull", false, "let the trivy backend pull images from a remote registry when absent locally (default: scan only local images)")

		resolveHosts = fs.Bool("resolve-hosts", true, "resolve contacted remote IPs to hostnames via reverse DNS for the Hosts/Trends views (best-effort)")

		trackBrowser = fs.Bool("browser", false, "track URLs visited from browsers: read the users' browser history (Chrome/Chromium/Edge/Brave/Vivaldi/Opera, Firefox) and serve them in the GUI (sensitive personal data; off by default)")
	)
	rf := addRuleFlags(fs)
	inf := addIntelFlags(fs)
	fs.Parse(args)
	setupLog(*verbose)

	sev, err := detect.ParseSeverity(*minSev)
	if err != nil {
		return err
	}
	if *listFields != "" {
		for _, f := range rules.FieldsFor(*listFields) {
			fmt.Println(f)
		}
		return nil
	}
	ruleSet, err := rf.load()
	if err != nil {
		return err
	}
	if *validate {
		for _, r := range ruleSet.Rules {
			m := r.Meta()
			fmt.Printf("ok  %-40s %-9s %s\n", m.ID, m.Severity, r.File)
		}
		for _, s := range ruleSet.Skipped {
			fmt.Printf("skip %s (%s): %s\n", s.File, s.Title, s.Reason)
		}
		fmt.Printf("%d rule(s) valid", len(ruleSet.Rules))
		if len(ruleSet.Skipped) > 0 {
			fmt.Printf(", %d skipped", len(ruleSet.Skipped))
		}
		if len(ruleSet.Syscalls) > 0 {
			fmt.Printf("; extra syscalls: %s", strings.Join(ruleSet.Syscalls, ","))
		}
		if len(ruleSet.Paths) > 0 {
			fmt.Printf("; extra paths: %d", len(ruleSet.Paths))
		}
		fmt.Println()
		return nil
	}
	actions := map[string]bool{}
	for _, a := range splitList(*respond) {
		if a != "kill" && a != "quarantine" && a != "block" {
			return fmt.Errorf("-respond: unknown action %q (valid: kill, quarantine, block)", a)
		}
		actions[a] = true
	}
	respSev, err := detect.ParseSeverity(*respondSev)
	if err != nil {
		return err
	}

	// ---- threat intel
	icfg, err := inf.config(*stateDir)
	if err != nil {
		return err
	}
	intelMgr := intel.NewManager(icfg)

	// ---- protected files: binary, rules, feeds, state
	self, _ := os.Executable()
	protectedFiles := integrity.ExpandFiles(append(append([]string{self}, rf.paths()...),
		append(append(splitList(*yaraPaths), splitList(*clamavPaths)...), icfg.Files...)...))
	protectedPrefixes := slices.Clone(protectedFiles)

	procs := proc.NewTable()
	extra := make([]detect.Rule, 0, len(ruleSet.Rules)+8)
	for _, r := range ruleSet.Rules {
		extra = append(extra, r)
	}
	if intelMgr.Enabled() {
		extra = append(extra, intel.Rules(intelMgr)...)
	}
	extra = append(extra, integrity.Rules(protectedPrefixes)...)

	// ---- behavioural analytics: per-executable statistical baselines
	var profiler *behavior.Profiler
	if *behave {
		bpath := *behaveState
		if bpath == "" {
			bpath = filepath.Join(*stateDir, "behavior.json")
		}
		profiler = behavior.New(behavior.Config{Path: bpath, MinObs: *behaveMinObs, MinAge: *behaveMinAge, StallSpan: *behaveStallSpan})
		extra = append(extra, behavior.Rules(profiler)...)
	}

	engine := detect.NewEngine(procs, detect.Options{
		MinSeverity: sev, Dedup: *dedup, Disabled: splitList(*disable), NoBuiltin: *rf.noBuiltin, Extra: extra,
	})

	if *listRules {
		src := map[string]string{}
		for _, r := range engine.Rules() {
			if yr, ok := r.(*rules.Rule); ok {
				src[r.Meta().ID] = yr.File
			}
		}
		for _, m := range allMetas(engine, *rateLimit) {
			s := src[m.ID]
			if s == "" {
				s = "builtin"
			}
			fmt.Printf("%-34s %-9s %-60s %-28s %s\n", m.ID, m.Severity, trunc(m.Name, 60), strings.Join(m.MITRE, ","), s)
		}
		return nil
	}

	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root (or with CAP_BPF+CAP_PERFMON+CAP_SYS_RESOURCE)")
	}
	printEv, err := parseEventTypes(*showEvents)
	if err != nil {
		return err
	}
	printer := output.New(os.Stdout, *jsonOut)

	// ---- telemetry configuration
	cfg := probe.Config{WatchSyscalls: defaultWatch(), SensitivePaths: defaultPaths()}
	for name, mode := range integrity.WatchSyscalls {
		if mode == "self0" {
			if cfg.WatchSyscalls[name]&probe.WatchEmit == 0 {
				cfg.WatchSyscalls[name] |= probe.WatchSelf0
			}
		} else {
			cfg.WatchSyscalls[name] |= probe.WatchEmit
		}
	}
	for _, s := range splitList(*extraWatch) {
		cfg.WatchSyscalls[s] |= probe.WatchEmit
	}
	for _, p := range splitList(*extraPaths) {
		cfg.SensitivePaths = append(cfg.SensitivePaths, probe.SensitivePath{Prefix: p})
	}
	for _, sc := range ruleSet.Syscalls {
		cfg.WatchSyscalls[sc] |= probe.WatchEmit
	}
	for _, p := range protectedPrefixes {
		cfg.SensitivePaths = append(cfg.SensitivePaths, probe.SensitivePath{Prefix: p, WriteOnly: true})
	}
	cfg.SensitivePaths = mergePaths(cfg.SensitivePaths, rules.ExpandPaths(ruleSet.Paths))

	if err := procs.Seed(); err != nil {
		slog.Warn("seeding process table from /proc failed", "err", err)
	}
	p, err := probe.Load(cfg)
	if err != nil {
		return err
	}

	// ---- BPF LSM enforcer
	var enf *probe.Enforcer
	blocklistFile := filepath.Join(*stateDir, "blocklist.json")
	_, haveBlocklist := os.Stat(blocklistFile)
	wantBlock := *enforce && (actions["block"] || haveBlocklist == nil)
	if wantBlock || *protect {
		if ok, known := probe.LSMAvailable(); known && !ok {
			slog.Warn("BPF LSM is not enabled (boot with lsm=...,bpf); blocking falls back to kill-on-exec, -protect is unavailable")
		} else if enf, err = probe.LoadEnforcer(probe.EnforceConfig{Block: wantBlock, Protect: *protect}); err != nil {
			slog.Warn("BPF LSM enforcer unavailable; blocking falls back to kill-on-exec", "err", err)
			enf = nil
		}
	}
	if enf != nil {
		for _, sk := range enf.Skipped {
			slog.Warn("LSM hook unavailable on this kernel", "detail", sk)
		}
	}
	var protectedInodes []probe.Inode
	if enf != nil && *protect {
		for _, f := range protectedFiles {
			if in, err := probe.InodeOf(f); err == nil {
				enf.Protect(in)
				protectedInodes = append(protectedInodes, in)
			}
		}
	}

	// ---- responder (also needed to enforce an existing blocklist)
	var resp *response.Responder
	if len(actions) > 0 || haveBlocklist == nil {
		resp, err = response.New(response.Config{
			Kill: actions["kill"], Quarantine: actions["quarantine"], Block: actions["block"],
			KillRules: splitList(*killRules), MinSeverity: respSev, Exclude: splitList(*respExcl), StateDir: *stateDir,
		}, enf)
		if err != nil {
			return err
		}
		for _, a := range resp.LoadBlocklist() {
			printer.Record("response", a.String(), a)
		}
	}

	// ---- exclusions (allowlist): suppress matching alerts and response.
	exclPath := *exclFile
	if exclPath == "" {
		exclPath = filepath.Join(*stateDir, "exclusions.yml")
	}
	dismissedPath := filepath.Join(filepath.Dir(exclPath), "suggest-dismissed.json")
	var exclSet atomic.Pointer[exclude.Set]
	exclSet.Store(exclude.NewSet(nil))
	var exclMu sync.Mutex
	var exclMtime time.Time
	// loadExclusions reloads the file when its mtime has advanced. It is called
	// both from the periodic poll (catching CLI and hand edits from other
	// processes) and, via the web server's OnExclusionsChanged hook, the instant
	// the in-process GUI writes the file — so edits take effect immediately
	// rather than after the next poll. The mutex serialises those two callers.
	loadExclusions := func() {
		exclMu.Lock()
		defer exclMu.Unlock()
		st, err := os.Stat(exclPath)
		if err != nil {
			if !os.IsNotExist(err) {
				slog.Warn("exclusions", "err", err)
			}
			return
		}
		if st.ModTime().Equal(exclMtime) {
			return
		}
		set, err := exclude.Load(exclPath)
		if err != nil {
			slog.Warn("exclusions", "err", err)
			return
		}
		exclMtime = st.ModTime()
		exclSet.Store(set)
		slog.Info("exclusions loaded", "file", exclPath, "count", set.Len())
	}
	loadExclusions()
	engine.SetExclude(func(ruleID, comm, exe, cmdline string, _, uid uint32) (bool, string) {
		return exclSet.Load().Match(ruleID, comm, exe, cmdline, uid)
	})
	resp.SetExcluded(func(exe, comm string, _, uid uint32) bool {
		ok, _ := exclSet.Load().Match("", comm, exe, "", uid)
		return ok
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Declared here so the scanner/alert closures below capture it; created
	// further down once stateDir and ctx are settled.
	var tlStore *timeline.Store
	hostReg := netmon.New(netmon.Config{Resolve: *resolveHosts, File: filepath.Join(*stateDir, "db", "docs", "hosts.json.gz")}) // foreign-host registry (fed below), persisted across restarts
	hostReg.StartResolver(ctx)                                                                                                  // best-effort reverse DNS, off the event loop
	hostReg.StartPersister(ctx, time.Minute)                                                                                    // periodic + shutdown snapshot

	// ---- intel + YARA
	if intelMgr.Enabled() {
		if err := intelMgr.Rebuild(); err != nil {
			slog.Warn("threat intel", "err", err)
		}
	}
	yr, err := loadYara(splitList(*yaraPaths), intelMgr.Store().Yara)
	if err != nil {
		return err
	}
	for _, s := range yr.Skipped() {
		slog.Warn("YARA rule skipped", "rule", s)
	}
	clamDB, err := loadClam(splitList(*clamavPaths))
	if err != nil {
		return err
	}
	if clamDB != nil {
		st := clamDB.Stats()
		slog.Info("ClamAV signatures loaded", "files", st.Files, "md5", st.MD5, "sha1", st.SHA1,
			"sha256", st.SHA256, "allow", st.Allow, "skipped", st.Skipped)
	}

	// ---- scanner
	var scanner *scan.Scanner
	var scanWG sync.WaitGroup
	if *doScan {
		scanner = scan.New(scan.Config{
			Workers: *scanWorkers, MaxSize: *scanMax, Intel: intelMgr.Store, Yara: yr, Clam: clamDB,
			Packages: *verifyPkgs, Exclude: splitList(*scanExcl),
		})
		scanner.Start(ctx, func(r scan.Result) {
			alerts := scan.Findings(r)
			h := &event.Header{PID: r.PID, Comm: r.Comm, Time: time.Now()}
			if pr, ok := procs.Get(r.PID); ok {
				h.PPID, h.UID, h.EUID = pr.PPID, pr.UID, pr.EUID
			}
			for _, a := range alerts {
				engine.Raise(a.Meta, a.Finding, h)
			}
			for _, a := range resp.OnScan(r, alerts) {
				printer.Record("response", a.String(), a)
				tlStore.AppendResponse(a.Kind, a.String(), a.PID, a)
			}
		})
	}
	var yaraMu sync.Mutex
	intelMgr.OnUpdate = func(s *intel.Store) {
		slog.Info("threat intel loaded", "indicators", s.Len(), "yara_rules", len(s.Yara), "by_kind", fmt.Sprint(s.Counts()))
		if scanner == nil {
			return
		}
		scanner.Invalidate()
		if len(s.Yara) > 0 && scan.YaraSupported {
			yaraMu.Lock()
			defer yaraMu.Unlock()
			if y, err := loadYara(splitList(*yaraPaths), s.Yara); err == nil {
				// The previous rule set may still be in use by a worker: leak
				// it rather than risk a use-after-free (updates are hourly).
				scanner.SetYara(y)
			}
		}
	}
	if intelMgr.Enabled() && (len(icfg.URLs) > 0 || icfg.OTXKey != "") {
		go func() {
			if err := intelMgr.Update(ctx); err != nil {
				slog.Warn("threat intel update", "err", err)
			}
			intelMgr.Run(ctx, *inf.refresh)
		}()
	}

	// ---- integrity
	var attestProd *attest.Producer
	var attestClose func()
	var integMon *integrity.Monitor
	var integWG sync.WaitGroup
	if *integ {
		integMon = integrity.New(integrity.Config{
			Interval: *integEvery, Files: protectedFiles, Canary: true, LivePIDs: procs.Live, IMA: *imaOn,
			ProgramIDs: func() []ebpf.ProgramID {
				ids := p.ProgramIDs()
				if enf != nil {
					ids = append(ids, enf.ProgramIDs()...)
				}
				return ids
			},
			// Re-apply enforcement-map entries an attacker may have flushed
			// (e.g. bpftool map delete), and report how many were missing.
			Reseal: func() int {
				n := 0
				if enf != nil {
					for _, in := range protectedInodes {
						if !enf.IsProtected(in) {
							n++
						}
						enf.Protect(in)
					}
				}
				n += resp.Reseal()
				return n
			},
			// Sum of events dropped by a full ring buffer, across sensors.
			Drops: func() uint64 {
				d := p.Drops()
				if enf != nil {
					d += enf.Drops()
				}
				return d
			},
		}, func(m detect.Meta, f *detect.Finding) {
			engine.Raise(m, f, &event.Header{PID: uint32(os.Getpid()), Comm: "perch", Time: time.Now()})
		})
		integMon.Baseline()
	}

	// ---- attest (forward-secure dead-man's-switch heartbeat)
	// Emits an authenticated, hash-chained digest of perch's running state to an
	// out-of-band sink. The alarm fires on the verifier, off-box: silence, a
	// sequence gap or a bad MAC all mean this host went quiet or was tampered
	// with. The seed is held only in memory here (never persisted), so an
	// attacker who later compromises the host cannot forge earlier heartbeats.
	if *attestOn {
		var seed []byte
		if *attestSeedFile != "" {
			b, err := os.ReadFile(*attestSeedFile)
			if err != nil {
				return fmt.Errorf("attest seed-file: %w", err)
			}
			if seed, err = hex.DecodeString(strings.TrimSpace(string(b))); err != nil || len(seed) < attest.SeedLen {
				return fmt.Errorf("attest seed-file %q: expected at least %d bytes of hex", *attestSeedFile, attest.SeedLen)
			}
		} else {
			var err error
			if seed, err = attest.NewSeed(); err != nil {
				return fmt.Errorf("attest seed: %w", err)
			}
			slog.Warn("attest: generated an ephemeral heartbeat seed — copy it to the verifier now and set -attest-seed-file to reuse it; it is not stored",
				"seed", hex.EncodeToString(seed))
		}
		chain, err := attest.NewChain(seed, attest.Options{})
		for i := range seed { // wipe the seed from memory; the chain kept only k_0
			seed[i] = 0
		}
		if err != nil {
			return fmt.Errorf("attest chain: %w", err)
		}
		db, err := store.Open(filepath.Join(*stateDir, "db"))
		if err != nil {
			return fmt.Errorf("attest store: %w", err)
		}
		storeSink, err := attest.NewStoreSink(db)
		if err != nil {
			return fmt.Errorf("attest sink: %w", err)
		}
		sinks := attest.MultiSink{storeSink}
		if *attestSyslog != "" {
			ss, err := attest.NewSyslogSink(attest.SyslogConfig{Addr: *attestSyslog, Plaintext: *attestSyslogIns})
			if err != nil {
				return fmt.Errorf("attest syslog: %w", err)
			}
			sinks = append(sinks, ss)
		}
		state := func() (any, error) {
			rs := engine.Rules()
			ids := make([]string, 0, len(rs))
			for _, r := range rs {
				ids = append(ids, r.Meta().ID)
			}
			sort.Strings(ids)
			rh := sha256.Sum256([]byte(strings.Join(ids, "\n")))
			progIDs := p.ProgramIDs()
			if enf != nil {
				progIDs = append(progIDs, enf.ProgramIDs()...)
			}
			progs := make([]uint32, len(progIDs))
			for i, id := range progIDs {
				progs[i] = uint32(id)
			}
			slices.Sort(progs)
			drops := p.Drops()
			if enf != nil {
				drops += enf.Drops()
			}
			return map[string]any{
				"time":         time.Now().UTC().Format(time.RFC3339Nano),
				"pid":          os.Getpid(),
				"rules":        len(ids),
				"rules_sha256": hex.EncodeToString(rh[:]),
				"bpf_programs": progs,
				"drops":        drops,
				"enforcer":     enf != nil,
			}, nil
		}
		attestProd = attest.New(attest.Config{Interval: *attestEvery, Chain: chain, Sink: sinks, State: state},
			func(m detect.Meta, f *detect.Finding) {
				engine.Raise(m, f, &event.Header{PID: uint32(os.Getpid()), Comm: "perch", Time: time.Now()})
			})
		attestClose = func() { sinks.Close(); chain.Close() }
	}
	if attestClose != nil {
		defer attestClose()
	}

	slog.Info("perch running", "rules", len(engine.Rules()), "yaml_rules", len(ruleSet.Rules),
		"sigma_skipped", len(ruleSet.Skipped), "processes", procs.Len(), "watched_syscalls", len(cfg.WatchSyscalls),
		"sensitive_paths", len(cfg.SensitivePaths), "scan", scanner != nil, "yara_rules", yr.Count(),
		"intel_indicators", intelMgr.Store().Len(), "enforcer", enf != nil, "respond", *respond, "protect", enf != nil && *protect)

	// ---- timeline (durable record of every event/alert + local web GUI)
	if *tl {
		// Default to the embedded segmented database under <state>/db/timeline.
		// -timeline-file selects the legacy single-file mode (or '-' for memory
		// only) and takes precedence when set.
		var cfg timeline.Config
		var recordInfo string
		switch {
		case *tlFile == "-":
			cfg = timeline.Config{Max: *tlMax} // memory only
			recordInfo = "(memory only)"
		case *tlFile != "":
			cfg = timeline.Config{File: *tlFile, Max: *tlMax, MaxFileBytes: *tlMaxSize, Compress: *tlCompress}
			recordInfo = *tlFile
		default:
			dir := *tlDir
			if dir == "" {
				dir = filepath.Join(*stateDir, "db", "timeline")
			}
			cfg = timeline.Config{
				Dir: dir, Max: *tlMax,
				SegmentBytes: *tlSegSize, KeepBytes: *tlKeepGB,
				MaxAge: *tlMaxAge, Archive: *tlArchive,
			}
			recordInfo = dir + " (database)"
		}
		tlStore, err = timeline.New(cfg)
		if err != nil {
			return fmt.Errorf("timeline: %w", err)
		}
		defer tlStore.Close()
		// Path the suggestion miner reads offline: the legacy file, or the
		// database directory (store-aware), or empty for memory-only.
		file := cfg.File
		if file == "" && cfg.Dir != "" {
			file = cfg.Dir
		}
		if *tlAddr != "" {
			if host, _, e := net.SplitHostPort(*tlAddr); e == nil {
				if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
					slog.Warn("timeline web GUI is not bound to loopback; it exposes sensitive host telemetry with no authentication", "addr", *tlAddr)
				}
			}
			srv := timeline.NewServer(tlStore, *tlAddr, timeline.Options{
				ExclusionsPath: exclPath, TimelinePath: file, DismissedPath: dismissedPath,
				SuggestMin: *suggestAfter, Net: hostReg,
				DepsPath:            filepath.Join(*stateDir, "db", "docs", "deps.json.gz"),
				OnExclusionsChanged: loadExclusions,
				VulnScan:            *vulnScan,
				VulnScanHost:        *vulnScanHost,
				VulnNative:          *vulnNative,
				VulnInterval:        *vulnInterval,
				TrivyPath:           *trivyPath,
				VulnAllowPull:       *vulnPull,
				BrowserTrack:        *trackBrowser,
				BrowserPath:         filepath.Join(*stateDir, "db", "docs", "browser.json.gz"),
			})
			if addr, e := srv.Start(ctx); e != nil {
				slog.Warn("timeline web GUI", "err", e)
			} else {
				slog.Info("timeline web GUI", "url", "http://"+addr)
			}
		}
		slog.Info("timeline recording", "to", recordInfo, "memory", *tlMax)
	}

	// ---- automatic exclusion suggestions from the live alert stream
	var sugg *suggest.Tracker
	if *suggestExcl {
		sugg = suggest.NewTracker(*suggestAfter)
	}

	// ---- alert consumer
	var alertWG sync.WaitGroup
	alertWG.Add(1)
	go func() {
		defer alertWG.Done()
		for a := range engine.Alerts() {
			tlStore.AppendAlert(a) // recorded even when excluded, for audit
			if a.Excluded {
				// A known false positive: show it, but marked INFO, and never
				// act on it. -show-excluded expands it to the full alert detail.
				if *showExcluded {
					printer.Alert(a)
				} else {
					printer.AlertExcluded(a)
				}
				continue // suppressed: no response
			}
			printer.Alert(a)
			if c, ok := sugg.Observe(a.Rule.ID, a.Exe, a.Comm, a.Time); ok {
				hint := "perch exclude add -rule " + c.Rule
				if c.Exe != "" {
					hint += " -exe " + c.Exe
				} else {
					hint += " -comm " + c.Comm
				}
				slog.Info("exclusion suggestion: rule keeps firing for one program; review and run the hint if benign",
					"rule", c.Rule, "exe", c.Exe, "comm", c.Comm, "count", c.Count, "hint", hint)
			}
			for _, act := range resp.OnAlert(a) {
				printer.Record("response", act.String(), act)
				tlStore.AppendResponse(act.Kind, act.String(), act.PID, act)
			}
		}
	}()

	// ---- producers: closing events only after every producer returned
	events := make(chan event.Event, 8192)
	var prodWG sync.WaitGroup
	prodWG.Add(1)
	go func() {
		defer prodWG.Done()
		if err := p.Run(events); err != nil {
			slog.Error("event reader stopped", "err", err)
		}
	}()
	if enf != nil {
		prodWG.Add(1)
		go func() {
			defer prodWG.Done()
			if err := enf.Run(events); err != nil {
				slog.Error("enforcer reader stopped", "err", err)
			}
		}()
	}
	go func() { prodWG.Wait(); close(events) }()

	if integMon != nil {
		integWG.Add(1)
		go func() { defer integWG.Done(); integMon.Run(ctx) }()
	}
	if attestProd != nil {
		integWG.Add(1)
		go func() { defer integWG.Done(); attestProd.Run(ctx) }()
	}
	if scanner != nil && *sweep {
		scanWG.Add(1)
		go func() {
			defer scanWG.Done()
			n := scanner.Sweep(ctx, os.Getpid())
			slog.Info("startup sweep queued", "images", n)
		}()
	}

	var closing bool
	ctlReqs := make(chan controlReq)
	if *ctlPath != "" {
		ctl, err := listenControl(*ctlPath)
		if err != nil {
			slog.Warn("control socket", "err", err)
		} else {
			defer ctl.close()
			go ctl.serve(ctlReqs)
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	stop := func() {
		closing = true
		slog.Info("shutting down")
		cancel()
		if err := profiler.Save(); err != nil {
			slog.Warn("behavior baseline save", "err", err)
		}
		p.Close() // closes the ring buffer; Run returns
		if enf != nil {
			enf.Close()
		}
	}
	sample := 2 * time.Second
	if *statsEvery > 0 {
		sample = *statsEvery
	}
	sampleTick := time.NewTicker(sample)
	gcTick := time.NewTicker(10 * time.Second)
	defer sampleTick.Stop()
	defer gcTick.Stop()

	rates := detect.NewRateMonitor(engine, *rateLimit)
	prevGlobal, _ := p.SyscallCounts()

loop:
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				break loop
			}
			if integMon != nil && integMon.FilterCanary(ev) {
				continue
			}
			h := ev.Hdr()
			if printEv[h.Type] && (*pidFilter == 0 || h.PID == uint32(*pidFilter)) {
				printer.Event(ev)
			}
			tlStore.AppendEvent(ev)
			engine.Handle(ev)
			if n, ok := ev.(*event.Net); ok && n.Dir == event.NetConnect {
				hostReg.Observe(n.Dst, n.DstPort, n.Protocol, n.PID, n.Comm, n.Time)
			}
			if scanner != nil && !closing {
				switch x := ev.(type) {
				case *event.Exec:
					scanner.SubmitExec(x.PID, x.Comm, x.Filename)
				case *event.Syscall:
					if x.Name == "finit_module" {
						scanner.SubmitFD(x.PID, x.Comm, int(int32(x.Args[0])), "module")
					}
				}
			}

		case <-sampleTick.C:
			if closing {
				continue // maps are closed; wait for the readers to drain
			}
			counts, err := p.ProcSyscalls()
			if err != nil {
				slog.Warn("read per-process syscall counts", "err", err)
				continue
			}
			r := rates.Sample(counts, time.Now())
			if *statsEvery > 0 {
				if global, err := p.SyscallCounts(); err == nil {
					printer.Stats(global, prevGlobal, sample, r, procs.Len(), *top)
					prevGlobal = global
				}
			}

		case <-gcTick.C:
			engine.GC()
			if !closing {
				for _, a := range resp.ReloadIfChanged() {
					printer.Record("response", a.String(), a)
					tlStore.AppendResponse(a.Kind, a.String(), a.PID, a)
				}
				loadExclusions()
				if err := profiler.Save(); err != nil {
					slog.Warn("behavior baseline save", "err", err)
				}
				if scanner != nil {
					scanner.LogStats()
				}
			}

		case req := <-ctlReqs:
			if req.cmd != "stop" {
				req.reply("error: unknown command " + strconv.Quote(req.cmd))
				continue
			}
			engine.Raise(integrity.MetaStop, &detect.Finding{
				Message: fmt.Sprintf("stop requested by %s(%d) uid=%d exe=%s", req.comm, req.pid, req.uid, req.exe),
				Key:     strconv.Itoa(int(req.pid)),
			}, &event.Header{PID: uint32(req.pid), UID: uint32(req.uid), Comm: req.comm, Time: time.Now()})
			req.reply("stopping")
			if !closing {
				stop()
			}

		case <-sig:
			if closing {
				os.Exit(1)
			}
			stop()
		}
	}

	// Stop every goroutine that can raise alerts before closing the engine.
	integWG.Wait()
	scanWG.Wait()
	if scanner != nil {
		scanner.Wait()
	}
	engine.Close()
	alertWG.Wait()
	return nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// defaultWatch lists syscalls that are emitted as individual events. Keep
// these rare: every call crosses into userspace.
func defaultWatch() map[string]uint32 {
	e, s0 := probe.WatchEmit, probe.WatchStr0
	return map[string]uint32{
		"ptrace":            e,
		"init_module":       e,
		"finit_module":      e,
		"delete_module":     e | s0,
		"memfd_create":      e | s0,
		"setuid":            e,
		"setgid":            e,
		"setreuid":          e,
		"setregid":          e,
		"setresuid":         e,
		"setresgid":         e,
		"bpf":               e,
		"mount":             e,
		"umount2":           e,
		"unshare":           e,
		"setns":             e,
		"kexec_load":        e,
		"kexec_file_load":   e,
		"process_vm_readv":  e,
		"process_vm_writev": e,
	}
}

// defaultPaths lists sensitive path prefixes. "any" prefixes report every
// open; the rest only modifications.
func defaultPaths() []probe.SensitivePath {
	anyAccess := []string{
		"/etc/shadow", "/etc/gshadow", "/etc/security/opasswd", "/etc/ssh/ssh_host_", "/root/.ssh/",
	}
	homes, _ := filepath.Glob("/home/*")
	for _, h := range homes {
		anyAccess = append(anyAccess, h+"/.ssh/")
	}
	var out []probe.SensitivePath
	for _, p := range anyAccess {
		out = append(out, probe.SensitivePath{Prefix: p})
	}
	for _, p := range detect.PersistencePrefixes {
		if rest, ok := strings.CutPrefix(p, "~/"); ok {
			out = append(out, probe.SensitivePath{Prefix: "/root/" + rest, WriteOnly: true})
			for _, h := range homes {
				out = append(out, probe.SensitivePath{Prefix: h + "/" + rest, WriteOnly: true})
			}
			continue
		}
		out = append(out, probe.SensitivePath{Prefix: p, WriteOnly: true})
	}
	return out
}

// mergePaths adds rule-requested prefixes. If a prefix is requested both
// write-only and for any access, any access wins.
func mergePaths(base []probe.SensitivePath, add []rules.PathSpec) []probe.SensitivePath {
	idx := map[string]int{}
	for i, p := range base {
		idx[p.Prefix] = i
	}
	for _, p := range add {
		if i, ok := idx[p.Prefix]; ok {
			base[i].WriteOnly = base[i].WriteOnly && p.WriteOnly
			continue
		}
		idx[p.Prefix] = len(base)
		base = append(base, probe.SensitivePath{Prefix: p.Prefix, WriteOnly: p.WriteOnly})
	}
	return base
}

func parseEventTypes(s string) (map[event.Type]bool, error) {
	out := map[event.Type]bool{}
	for _, name := range splitList(s) {
		if name == "all" {
			for _, t := range event.Types {
				out[t] = true
			}
			continue
		}
		t, ok := event.ParseType(name)
		if !ok {
			var keys []string
			for _, t := range event.Types {
				keys = append(keys, t.String())
			}
			sort.Strings(keys)
			return nil, fmt.Errorf("unknown event type %q (valid: %s, all)", name, strings.Join(keys, ", "))
		}
		out[t] = true
	}
	return out, nil
}
