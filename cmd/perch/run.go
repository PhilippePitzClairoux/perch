package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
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
	"github.com/perch/perch/internal/container"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/dnsnames"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/exclude"
	"github.com/perch/perch/internal/integrity"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/localauth"
	"github.com/perch/perch/internal/netmon"
	"github.com/perch/perch/internal/output"
	"github.com/perch/perch/internal/probe"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/response"
	"github.com/perch/perch/internal/rules"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/sigstatus"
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

		stateDir     = fs.String("state-dir", defaultStateDir, "directory for quarantine, blocklist and intel cache")
		ctlPath      = fs.String("control", defaultControlSocket, "control socket for \"perch stop\" ('' = off)")
		exclFile     = fs.String("exclusions", "", "YAML exclusions (allowlist) file; suppresses matching alerts and response (default <state-dir>/exclusions.yml)")
		showExcluded = fs.Bool("show-excluded", false, "print the full detail of excluded alerts (they are otherwise shown as a one-line INFO false-positive marker)")
		resolveHosts = fs.Bool("resolve-hosts", true, "resolve contacted remote IPs to hostnames via reverse DNS for the Hosts/Trends views (best-effort)")
		trackBrowser = fs.Bool("browser", false, "track URLs visited from browsers: read the users' browser history (Chrome/Chromium/Edge/Brave/Vivaldi/Opera, Firefox) and serve them in the GUI (sensitive personal data; off by default)")
		inContainers = fs.Bool("containers", true, "watch processes in containers too; =false ignores them entirely, blocklist included")
	)
	// Cohesive flag clusters (see runflags.go), mirroring addRuleFlags below.
	rf := addRuleFlags(fs)
	inf := addIntelFlags(fs)
	sf := addScanFlags(fs)
	rsp := addRespondFlags(fs)
	ig := addIntegrityFlags(fs)
	af := addAttestFlags(fs)
	bf := addBehaviorFlags(fs)
	tf := addTimelineFlags(fs)
	vf := addVulnFlags(fs)
	fs.Parse(args)
	// With the web console on (-gui), the terminal is for application logs: send
	// slog to stdout and keep the live detection feed off the terminal (it is
	// recorded and shown in the console instead). Without it, stdout is the
	// detection feed and slog stays on stderr, so the two can be piped apart.
	guiOn := *tf.gui
	logW := io.Writer(os.Stderr)
	if guiOn {
		logW = os.Stdout
	}
	setupLog(*verbose, logW)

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
	var sigs *sigstatus.Tracker // feeds the console's Signatures tab
	if guiOn && !*validate {
		sigs = sigstatus.New(sigstatus.Config{
			YaraPaths: splitList(*sf.yara), SigmaPaths: splitList(*rf.sigmaFiles),
			RulePaths: splitList(*rf.ruleFiles), ClamPaths: splitList(*sf.clamav),
			Scan: *sf.enabled, MinSeverity: sev, Disabled: splitList(*disable),
		})
	}
	ruleSet, err := rf.load()
	if err != nil {
		return err
	}
	sigs.SetRules(ruleSet)
	if *validate {
		for _, r := range ruleSet.Rules {
			m := r.Meta()
			fmt.Printf("ok  %-40s %-9s %s\n", m.ID, m.Severity, r.File)
			if r.Partial != "" {
				fmt.Printf("    partial: %s\n", r.Partial)
			}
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
	for _, a := range splitList(*rsp.actions) {
		if a != "kill" && a != "quarantine" && a != "block" {
			return fmt.Errorf("-respond: unknown action %q (valid: kill, quarantine, block)", a)
		}
		actions[a] = true
	}
	respSev, err := detect.ParseSeverity(*rsp.minSev)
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
		append(append(splitList(*sf.yara), splitList(*sf.clamav)...), icfg.Files...)...))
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
	if *bf.enabled {
		bpath := *bf.state
		if bpath == "" {
			bpath = filepath.Join(*stateDir, "behavior.json")
		}
		profiler = behavior.New(behavior.Config{Path: bpath, MinObs: *bf.minObs, MinAge: *bf.minAge, StallSpan: *bf.stallSpan})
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
	// In GUI mode the detection feed is discarded from the terminal (it lives in
	// the web console and the database); otherwise it streams to stdout.
	printW := io.Writer(os.Stdout)
	if guiOn {
		printW = io.Discard
	}
	printer := output.New(printW, *jsonOut)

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
	containers := container.NewResolver(procs)
	containers.Seed()
	engine.SetPrivate(containers.Private)
	p, err := probe.Load(cfg)
	if err != nil {
		return err
	}

	// ---- BPF LSM enforcer
	var enf *probe.Enforcer
	blocklistFile := filepath.Join(*stateDir, "blocklist.json")
	_, haveBlocklist := os.Stat(blocklistFile)
	wantBlock := *rsp.enforce && (actions["block"] || haveBlocklist == nil)
	if wantBlock || *rsp.protect {
		if ok, known := probe.LSMAvailable(); known && !ok {
			slog.Warn("BPF LSM is not enabled (boot with lsm=...,bpf); blocking falls back to kill-on-exec, -protect is unavailable")
		} else if enf, err = probe.LoadEnforcer(probe.EnforceConfig{Block: wantBlock, Protect: *rsp.protect}); err != nil {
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
	if enf != nil && *rsp.protect {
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
			KillRules: splitList(*rsp.killOn), MinSeverity: respSev, Exclude: splitList(*rsp.exclude), StateDir: *stateDir,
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
	engine.SetExclude(func(a *detect.Alert) (bool, string) {
		return exclSet.Load().Match(exclude.Subject{Rule: a.Rule.ID, Comm: a.Comm, Exe: a.Exe,
			Cmdline: a.Cmdline, UID: a.UID, Container: a.Container})
	})
	resp.SetExcluded(func(exe, comm string, c *event.Containment) bool {
		ok, _ := exclSet.Load().Match(exclude.Subject{Comm: comm, Exe: exe, Container: c})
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

	// ---- names of remote hosts, only if a rule asks for them
	if slices.ContainsFunc(ruleSet.Rules, (*rules.Rule).UsesHostnames) {
		if names, err := dnsnames.Open(); err != nil {
			slog.Warn("rules on remote host names cannot fire", "err", err)
			sigs.HostnamesUnavailable()
		} else {
			go names.Run(ctx)
			engine.SetHostnames(names.Names)
		}
	}

	// ---- intel + YARA
	if intelMgr.Enabled() {
		if err := intelMgr.Rebuild(); err != nil {
			slog.Warn("threat intel", "err", err)
		}
	}
	yr, err := loadYara(splitList(*sf.yara), intelMgr.Store().Yara)
	if err != nil {
		return err
	}
	for _, s := range yr.Skipped() {
		slog.Warn("YARA rule skipped", "rule", s.String())
	}
	sigs.SetYara(yr)
	clamDB, err := loadClam(splitList(*sf.clamav))
	if err != nil {
		return err
	}
	sigs.SetClam(clamDB)
	if clamDB != nil {
		st := clamDB.Stats()
		slog.Info("ClamAV signatures loaded", "files", st.Files, "md5", st.MD5, "sha1", st.SHA1,
			"sha256", st.SHA256, "allow", st.Allow, "skipped", st.Skipped)
	}

	// ---- scanner
	var scanner *scan.Scanner
	var scanWG sync.WaitGroup
	if *sf.enabled {
		scanner = scan.New(scan.Config{
			Workers: *sf.workers, MaxSize: *sf.maxSize, Intel: intelMgr.Store, Yara: yr, Clam: clamDB,
			Packages: *sf.verifyPkgs, Exclude: splitList(*sf.exclude),
			Containers: containers, SkipContainers: !*inContainers,
		})
		scanner.Start(ctx, func(r scan.Result) {
			alerts := scan.Findings(r)
			h := &event.Header{PID: r.PID, Comm: r.Comm, Time: time.Now(), Container: r.Container}
			if pr, ok := procs.Get(r.PID); ok {
				h.PPID, h.UID, h.EUID = pr.PPID, pr.UID, pr.EUID
			}
			for _, a := range alerts {
				engine.Raise(a.Meta, a.Finding, h)
			}
			for _, a := range resp.OnScan(r, alerts) {
				printer.Record("response", a.String(), a)
				tlStore.AppendResponse(a.Kind, a.String(), a.PID, a.Container, a)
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
			y, err := loadYara(splitList(*sf.yara), s.Yara)
			if err != nil {
				slog.Warn("YARA refresh failed; keeping the previous rules", "err", err)
				sigs.YaraRefreshFailed()
				return
			}
			// The previous rule set may still be in use by a worker: leak
			// it rather than risk a use-after-free (updates are hourly).
			scanner.SetYara(y)
			sigs.SetYara(y)
		}
	}
	intelMgr.OnResult = sigs.SetFeedResult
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
	if *ig.enabled {
		integMon = integrity.New(integrity.Config{
			Interval: *ig.interval, Files: protectedFiles, Canary: true, LivePIDs: procs.Live, IMA: *ig.ima,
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
	if *af.enabled {
		var seed []byte
		if *af.seedFile != "" {
			b, err := os.ReadFile(*af.seedFile)
			if err != nil {
				return fmt.Errorf("attest seed-file: %w", err)
			}
			if seed, err = hex.DecodeString(strings.TrimSpace(string(b))); err != nil || len(seed) < attest.SeedLen {
				return fmt.Errorf("attest seed-file %q: expected at least %d bytes of hex", *af.seedFile, attest.SeedLen)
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
		if *af.syslog != "" {
			ss, err := attest.NewSyslogSink(attest.SyslogConfig{Addr: *af.syslog, Plaintext: *af.syslogInsecure})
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
		attestProd = attest.New(attest.Config{Interval: *af.interval, Chain: chain, Sink: sinks, State: state},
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
		"intel_indicators", intelMgr.Store().Len(), "enforcer", enf != nil, "respond", *rsp.actions, "protect", enf != nil && *rsp.protect)

	// ---- timeline (durable record of every event/alert + local web console)
	// -gui implies recording, since the console reads from the database.
	if *tf.enabled || guiOn {
		// Default to the embedded segmented database under <state>/db/timeline.
		// -timeline-file selects the legacy single-file mode (or '-' for memory
		// only) and takes precedence when set.
		var cfg timeline.Config
		var recordInfo string
		switch {
		case *tf.file == "-":
			cfg = timeline.Config{Max: *tf.max} // memory only
			recordInfo = "(memory only)"
		case *tf.file != "":
			cfg = timeline.Config{File: *tf.file, Max: *tf.max, MaxFileBytes: *tf.maxFileSize, Compress: *tf.compress}
			recordInfo = *tf.file
		default:
			dir := *tf.dir
			if dir == "" {
				dir = filepath.Join(*stateDir, "db", "timeline")
			}
			cfg = timeline.Config{
				Dir: dir, Max: *tf.max,
				SegmentBytes: *tf.segSize, KeepBytes: *tf.keepBytes,
				MaxAge: *tf.maxAge, Archive: *tf.archive,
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
		if guiOn && *tf.addr != "" {
			if host, _, e := net.SplitHostPort(*tf.addr); e == nil {
				if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
					msg := "web console is not bound to loopback: your system password and host telemetry cross the network unencrypted"
					if !*tf.guiAuth {
						msg = "web console is not bound to loopback; it exposes sensitive host telemetry with no authentication"
					}
					slog.Warn(msg, "addr", *tf.addr)
				}
			}
			var auth timeline.Authenticator
			if *tf.guiAuth {
				owner, err := localauth.Starter()
				if *tf.guiUser != "" {
					owner, err = user.Lookup(*tf.guiUser)
				}
				if err != nil {
					return fmt.Errorf("find the account that can sign in to the web console (see -gui-user): %w", err)
				}
				pam, err := localauth.New(owner)
				if err != nil {
					slog.Error("web console sign-in is unavailable; every login will be refused", "err", err)
				}
				slog.Info("web console sign-in", "account", owner.Username)
				auth = pam
			} else {
				slog.Warn("web console authentication is off (-gui-auth=false): any local user can read it and change exclusions")
			}
			srv := timeline.NewServer(tlStore, *tf.addr, timeline.Options{
				ExclusionsPath: exclPath, TimelinePath: file, DismissedPath: dismissedPath,
				SuggestMin: *bf.suggestAfter, Net: hostReg,
				DepsPath:            filepath.Join(*stateDir, "db", "docs", "deps.json.gz"),
				VulnHistPath:        filepath.Join(*stateDir, "db", "docs", "vulnhist.json.gz"),
				OnExclusionsChanged: loadExclusions,
				Signatures:          sigs,
				Auth:                auth,
				VulnScan:            *vf.scan,
				VulnScanHost:        *vf.scanHost,
				VulnNative:          *vf.native,
				VulnInterval:        *vf.interval,
				TrivyPath:           *vf.trivyPath,
				VulnAllowPull:       *vf.allowPull,
				VulnComposeRoot:     *vf.composeRoot,
				BrowserTrack:        *trackBrowser,
				BrowserPath:         filepath.Join(*stateDir, "db", "docs", "browser.json.gz"),
			})
			if addr, e := srv.Start(ctx); e != nil {
				slog.Warn("timeline web GUI", "err", e)
			} else {
				slog.Info("timeline web GUI", "url", "http://"+addr)
			}
		}
		slog.Info("timeline recording", "to", recordInfo, "memory", *tf.max)
	}

	// ---- automatic exclusion suggestions from the live alert stream
	var sugg *suggest.Tracker
	if *bf.suggest {
		sugg = suggest.NewTracker(*bf.suggestAfter)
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
			if c, ok := sugg.Observe(a.Rule.ID, a.Exe, a.Comm, a.Container, a.Time); ok {
				hint := "perch exclude add -rule " + c.Rule
				if c.Exe != "" {
					hint += " -exe " + c.Exe
				} else {
					hint += " -comm " + c.Comm
				}
				if c.Container != "" {
					hint += " -container " + c.Container
				}
				slog.Info("exclusion suggestion: rule keeps firing for one program; review and run the hint if benign",
					"rule", c.Rule, "exe", c.Exe, "comm", c.Comm, "count", c.Count, "hint", hint)
			}
			for _, act := range resp.OnAlert(a) {
				printer.Record("response", act.String(), act)
				tlStore.AppendResponse(act.Kind, act.String(), act.PID, act.Container, act)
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
	if scanner != nil && *sf.sweep {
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
			containers.Observe(ev)
			if h.Container != nil && !*inContainers {
				procs.Observe(ev)
				continue
			}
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
					scanner.SubmitExec(x.PID, x.Comm, x.Filename, x.Container)
				case *event.Syscall:
					scanner.SubmitModule(x)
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
					tlStore.AppendResponse(a.Kind, a.String(), a.PID, a.Container, a)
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
		"finit_module":      e | probe.WatchFD0,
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
		"move_mount":        e,
		"chroot":            e,
		"pivot_root":        e,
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
