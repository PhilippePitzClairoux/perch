package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"

	"github.com/perch/perch/internal/apps"
	"github.com/perch/perch/internal/attest"
	"github.com/perch/perch/internal/backlog"
	"github.com/perch/perch/internal/behavior"
	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/container"
	"github.com/perch/perch/internal/detect"
	"github.com/perch/perch/internal/dnsnames"
	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/exclude"
	"github.com/perch/perch/internal/hostwatch"
	"github.com/perch/perch/internal/incident"
	"github.com/perch/perch/internal/integrity"
	"github.com/perch/perch/internal/intel"
	"github.com/perch/perch/internal/localauth"
	"github.com/perch/perch/internal/localcert"
	"github.com/perch/perch/internal/localname"
	"github.com/perch/perch/internal/netmon"
	"github.com/perch/perch/internal/network"
	"github.com/perch/perch/internal/output"
	"github.com/perch/perch/internal/perfmon"
	"github.com/perch/perch/internal/probe"
	"github.com/perch/perch/internal/proc"
	"github.com/perch/perch/internal/response"
	"github.com/perch/perch/internal/rules"
	"github.com/perch/perch/internal/scan"
	"github.com/perch/perch/internal/sigstatus"
	"github.com/perch/perch/internal/state"
	"github.com/perch/perch/internal/store"
	"github.com/perch/perch/internal/suggest"
	"github.com/perch/perch/internal/timeline"
)

func runMonitor(args []string) error {
	fs, o := newRunFlags(flag.ExitOnError)
	fs.Parse(args)
	cf, rf, inf, sf, rsp, ig, af, bf, tf, vf := o.core, o.rules, o.intel, o.scan, o.respond, o.integrity, o.attest, o.behavior, o.timeline, o.vuln
	settings, err := loadSettings(fs, o)
	if err != nil {
		return err
	}
	// With the web console on (-gui), the terminal is for application logs: send
	// slog to stdout and keep the live detection feed off the terminal (it is
	// recorded and shown in the console instead). Without it, stdout is the
	// detection feed and slog stays on stderr, so the two can be piped apart.
	guiOn := *tf.gui
	logW := io.Writer(os.Stderr)
	if guiOn {
		logW = os.Stdout
	}
	setupLog(*cf.verbose, logW)
	settings.log()

	sev, err := detect.ParseSeverity(*cf.minSev)
	if err != nil {
		return err
	}
	if *cf.listFields != "" {
		for _, f := range rules.FieldsFor(*cf.listFields) {
			fmt.Println(f)
		}
		return nil
	}
	var sigs *sigstatus.Tracker // feeds the console's Signatures tab
	if guiOn && !*cf.validate {
		sigs = sigstatus.New(sigstatus.Config{
			YaraPaths: splitList(*sf.yara), SigmaPaths: splitList(*rf.sigmaFiles),
			RulePaths: splitList(*rf.ruleFiles), ClamPaths: splitList(*sf.clamav),
			Scan: *sf.enabled, MinSeverity: sev, Disabled: splitList(*cf.disable),
		})
	}
	ruleSet, err := rf.load()
	if err != nil {
		return err
	}
	sigs.SetRules(ruleSet)
	if *cf.validate {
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
	icfg, err := inf.config(*cf.stateDir)
	if err != nil {
		return err
	}
	intelMgr := intel.NewManager(icfg)

	// ---- protected files: binary, rules, feeds, state
	self, _ := os.Executable()
	protectedFiles := integrity.ExpandFiles(append(append([]string{self}, rf.paths()...),
		append(append(splitList(*sf.yara), splitList(*sf.clamav)...), icfg.Files...)...))
	protectedPrefixes := append(slices.Clone(protectedFiles), serviceUnit) // and its .d directory
	if settings.path != "" {
		// Watched but not locked, since it may be edited while perch runs.
		protectedPrefixes = append(protectedPrefixes, settings.path)
	}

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
			bpath = filepath.Join(*cf.stateDir, "behavior.json")
		}
		profiler = behavior.New(behavior.Config{Path: bpath, MinObs: *bf.minObs, MinAge: *bf.minAge, StallSpan: *bf.stallSpan})
		extra = append(extra, behavior.Rules(profiler)...)
	}

	engine := detect.NewEngine(procs, detect.Options{
		MinSeverity: sev, Dedup: *cf.dedup, Disabled: splitList(*cf.disable), NoBuiltin: *rf.noBuiltin, Extra: extra,
	})

	if *cf.listRules {
		src := map[string]string{}
		for _, r := range engine.Rules() {
			if yr, ok := r.(*rules.Rule); ok {
				src[r.Meta().ID] = yr.File
			}
		}
		for _, m := range allMetas(engine, *cf.rateLimit) {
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
	printEv, err := parseEventTypes(*cf.showEvents)
	if err != nil {
		return err
	}
	// In GUI mode the detection feed is discarded from the terminal (it lives in
	// the web console and the database); otherwise it streams to stdout.
	printW := io.Writer(os.Stdout)
	if guiOn {
		printW = io.Discard
	}
	printer := output.New(printW, *cf.jsonOut)

	// ---- telemetry configuration
	cfg := probe.Config{WatchSyscalls: defaultWatch(), SensitivePaths: defaultPaths(),
		Sockets: detect.ContainerSockets, LSM: *cf.lsm, DNS: *cf.dns}
	for name, mode := range integrity.WatchSyscalls {
		if mode == "self0" {
			if cfg.WatchSyscalls[name]&probe.WatchEmit == 0 {
				cfg.WatchSyscalls[name] |= probe.WatchSelf0
			}
		} else {
			cfg.WatchSyscalls[name] |= probe.WatchEmit
		}
	}
	for _, s := range splitList(*cf.extraWatch) {
		cfg.WatchSyscalls[s] |= probe.WatchEmit
	}
	for _, p := range splitList(*cf.extraPaths) {
		cfg.SensitivePaths = append(cfg.SensitivePaths, probe.SensitivePath{Prefix: p})
	}
	for _, sc := range ruleSet.Syscalls {
		cfg.WatchSyscalls[sc] |= probe.WatchEmit
	}
	for _, p := range protectedPrefixes {
		cfg.SensitivePaths = append(cfg.SensitivePaths, probe.SensitivePath{Prefix: p, WriteOnly: true})
	}
	var webFolders []string
	if *sf.enabled && *sf.written {
		webFolders = folderPrefixes(splitList(*sf.webPaths))
		for _, p := range webFolders {
			cfg.SensitivePaths = append(cfg.SensitivePaths, probe.SensitivePath{Prefix: p, WriteOnly: true})
		}
	}
	cfg.SensitivePaths = mergePaths(cfg.SensitivePaths, rules.ExpandPaths(ruleSet.Paths))

	if err := procs.Seed(); err != nil {
		slog.Warn("seeding process table from /proc failed", "err", err)
	}
	// Programs that open a port from now on are seen by the sensors.
	seeding := time.Now()
	procs.SetListening(apps.Ports(), seeding)
	containers := container.NewResolver(procs)
	containers.Seed()
	engine.SetPrivate(containers.Private)
	p, err := probe.Load(cfg)
	if err != nil {
		return err
	}
	// Read events from now on, although the main loop starts much later: loading
	// signatures can take longer than the ring buffer lasts, above all while the
	// computer boots.
	sensed := make(chan event.Event, 1024)
	events := backlog.New(sensed, maxBacklog) // from the sensors to the main loop
	var prodWG sync.WaitGroup                 // closing sensed only after every producer returned
	prodWG.Go(func() {
		if err := p.Run(sensed); err != nil {
			slog.Error("event reader stopped", "err", err)
		}
	})

	// ---- BPF LSM enforcer
	var enf *probe.Enforcer
	blocklistFile := filepath.Join(*cf.stateDir, "blocklist.json")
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
	files := newFileLock(nil, nil)
	if enf != nil && *rsp.protect {
		files = newFileLock(enf, protectedFiles)
	}

	// ---- responder (also needed to enforce an existing blocklist)
	var resp *response.Responder
	judge := response.NewJudge(*rsp.minAlerts, *rsp.learn)
	if len(actions) > 0 || haveBlocklist == nil || *rsp.preview {
		resp, err = response.New(response.Config{
			Kill: actions["kill"], Quarantine: actions["quarantine"], Block: actions["block"],
			Preview: *rsp.preview, Judge: judge, KillRules: splitList(*rsp.killOn), MinSeverity: respSev, Exclude: splitList(*rsp.exclude), StateDir: *cf.stateDir,
		}, enf)
		if err != nil {
			return err
		}
		for _, a := range resp.LoadBlocklist() {
			printer.Record("response", a.String(), a)
		}
	}

	// ---- exclusions (allowlist): suppress matching alerts and response.
	exclPath := *cf.exclFile
	if exclPath == "" {
		exclPath = filepath.Join(*cf.stateDir, "exclusions.yml")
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
		parent, _ := a.Parent()
		return exclSet.Load().Match(exclude.Subject{Rule: a.Rule.ID, Signature: scan.Signature(a.Rule.ID, a.Details), Comm: a.Comm, Exe: a.Exe, Deleted: a.Deleted,
			Cmdline: a.Cmdline, UID: a.UID, Container: a.Container,
			ParentComm: parent.Comm, ParentExe: parent.Exe, ParentDeleted: parent.Deleted})
	})
	// subject describes a running program to the exclusions.
	subject := func(pid uint32) (s exclude.Subject) {
		pr, ok := procs.Get(pid)
		if !ok {
			return s
		}
		s = exclude.Subject{Comm: pr.Comm, Exe: pr.Exe, Deleted: pr.Deleted, Cmdline: pr.Cmdline(), UID: pr.UID, Container: pr.Container}
		if parent, ok := procs.Get(pr.PPID); ok {
			s.ParentComm, s.ParentExe, s.ParentDeleted = parent.Comm, parent.Exe, parent.Deleted
		}
		return s
	}
	resp.SetExcluded(func(exe, comm string, c *event.Containment) bool {
		ok, _ := exclSet.Load().Match(exclude.Subject{Comm: comm, Exe: exe, Container: c})
		return ok
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var integWG sync.WaitGroup // everything that raises alerts by itself

	// Declared here so the scanner/alert closures below capture it; created
	// further down once stateDir and ctx are settled.
	var tlStore *timeline.Store
	respond := func(acts []response.Action) {
		for _, act := range acts {
			kind := timeline.KindResponse
			if act.Preview() {
				kind = timeline.KindPreview
			}
			printer.Record(kind, act.String(), act)
			tlStore.AppendResponse(act.Kind, act.String(), act.PID, act.Container, act)
		}
	}
	// ---- DNS: the names of remote hosts, and suspicious lookups. The names come
	// from the lookups of processes (fed below) and from replies on the network.
	nameTable := dnsnames.NewTable()
	namesOf := func(a netip.Addr) []string { return nameTable.Names(a, time.Now()) }
	hostHeader := func() *event.Header { return &event.Header{Comm: "(host)", Time: time.Now()} }
	if names, err := dnsnames.Open(nameTable); err != nil {
		slog.Warn("DNS replies on the network are not read, so some remote host names stay unknown", "err", err)
		if !*cf.dns && slices.ContainsFunc(ruleSet.Rules, (*rules.Rule).UsesHostnames) {
			sigs.HostnamesUnavailable()
		}
	} else {
		names.Observe(p.DNS().Known, func(o dnsnames.Observation) {
			engine.Raise(dnsMetas[o.Kind], &detect.Finding{Message: o.Message, Key: o.Domain,
				Details: map[string]any{"domain": o.Domain}}, hostHeader())
		})
		integWG.Add(1)
		go func() { defer integWG.Done(); names.Run(ctx) }()
		namesOf = names.Names
	}
	engine.SetHostnames(namesOf)
	var hostNames func(netip.Addr) []string
	if *cf.resolveHosts {
		hostNames = namesOf
	}
	// The remote hosts contacted (fed below), kept across restarts.
	hostReg := netmon.New(netmon.Config{Names: hostNames, File: filepath.Join(*cf.stateDir, "db", "docs", "hosts.json.gz")})
	hostReg.StartPersister(ctx, time.Minute)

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
		slog.Info("ClamAV signatures loaded", "files", st.Files, "checksums", st.MD5+st.SHA1+st.SHA256,
			"contents", st.Body+st.Logical, "allow", st.Allow, "not_used", st.Other+st.Skipped)
	}

	incidents, newIncidents := incident.New(filepath.Join(*cf.stateDir, "db", "docs", "incidents.json.gz"), uint32(os.Getpid()))
	incidents.Names = namesOf

	// ---- applications
	var applications *apps.Manager
	if *sf.apps {
		defs, err := apps.Load(appDefinitions(*sf.appDefs, *cf.stateDir))
		if err != nil {
			slog.Warn("definitions of applications", "err", err)
		}
		applications = apps.New(apps.Config{
			Definitions: defs, File: filepath.Join(*cf.stateDir, "db", "docs", "apps.json.gz"), Script: scan.ScriptArgs,
			Container: func(pid uint32) *event.Containment {
				if p, ok := procs.Get(pid); ok {
					return p.Container
				}
				return nil
			},
			OnPorts: procs.SetListening,
			OnFolders: func(folders []string) {
				if !*sf.enabled || !*sf.written {
					return
				}
				if err := p.SetFolders(folders); err != nil {
					slog.Warn("folders of applications", "err", err)
				}
			},
		})
		engine.SetServer(applications.IsServer)
	}

	// ---- scanner
	var scanner *scan.Scanner
	var writtenScan *scan.WrittenScanner
	var scanWG sync.WaitGroup
	if *sf.enabled {
		scanner = scan.New(scan.Config{
			Workers: *sf.workers, MaxSize: *sf.maxSize, Intel: intelMgr.Store, Yara: yr, Clam: clamDB,
			Packages: *sf.verifyPkgs, Exclude: splitList(*sf.exclude),
			Containers: containers, SkipContainers: !*cf.inContainers,
		})
		handleScan := func(r scan.Result) {
			r.Prefer(func(signature string) bool {
				s := subject(r.PID)
				s.Rule, s.Signature = scan.MetaClamAV.ID, signature
				ok, _ := exclSet.Load().Match(s)
				return ok
			})
			alerts := scan.Findings(r)
			h := &event.Header{PID: r.PID, Comm: r.Comm, Time: time.Now(), Container: r.Container}
			if pr, ok := procs.Get(r.PID); ok {
				h.PPID, h.UID, h.EUID = pr.PPID, pr.UID, pr.EUID
			}
			for _, a := range alerts {
				engine.Raise(a.Meta, a.Finding, h)
			}
			respond(resp.OnScan(r))
		}
		scanner.Start(ctx, handleScan)
		if *sf.written {
			inWeb := scan.UnderAny(webFolders)
			writtenScan = scan.NewWrittenScanner(scanner, func(path string, c *event.Containment) bool {
				return inWeb(path) || c == nil && detect.StartupFile(path) || applications.Watches(path, c)
			}, handleScan)
		}
	}
	if scanner != nil {
		resp.SetInspect(scanner.ScanPath)
	}
	var memScan *scan.MemoryScanner
	if scanner != nil && *sf.memory {
		memScan = scan.NewMemoryScanner(scanner, scan.MemoryConfig{
			Interval: *sf.memoryIntv, Containers: containers, SkipContainers: !*cf.inContainers,
			Excluded: func(pid uint32, signature string) bool {
				s := subject(pid)
				if signature == "" {
					return exclSet.Load().SkipMemory(s)
				}
				s.Rule, s.Signature = scan.MetaMemory.ID+":"+signature, signature
				ok, _ := exclSet.Load().Match(s)
				return ok
			},
		}, func(pid uint32, a scan.Alert) {
			h := &event.Header{PID: pid, Time: time.Now()}
			if pr, ok := procs.Get(pid); ok {
				h.PPID, h.UID, h.EUID, h.Comm, h.Container = pr.PPID, pr.UID, pr.EUID, pr.Comm, pr.Container
			}
			engine.Raise(a.Meta, a.Finding, h)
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
				return files.reseal() + resp.Reseal()
			},
			// Sum of events dropped by a full ring buffer, across sensors.
			Drops: func() uint64 {
				d := p.Drops()
				if enf != nil {
					d += enf.Drops()
				}
				return d
			},
			Behind: func() bool { return events.Len() > 0 },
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
		db, err := store.Open(filepath.Join(*cf.stateDir, "db"))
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
		"sigma_skipped", len(ruleSet.Skipped), "processes", procs.Len(), "lsm_hooks", p.LSMHooks, "trace_hooks", p.TraceHooks, "watched_syscalls", len(cfg.WatchSyscalls),
		"sensitive_paths", len(cfg.SensitivePaths), "scan", scanner != nil, "yara_rules", yr.Count(),
		"intel_indicators", intelMgr.Store().Len(), "enforcer", enf != nil, "respond", *rsp.actions, "protect", enf != nil && *rsp.protect)

	var perf *perfmon.Monitor // feeds the console's Performance tab
	if guiOn {
		perf = newPerfMonitor(p, enf, scanner, events, *cf.dns)
		integWG.Add(1)
		go func() { defer integWG.Done(); perf.Run(ctx) }()
	}

	var node *network.Node // this device in a network of others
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
				dir = filepath.Join(*cf.stateDir, "db", "timeline")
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
		if *cf.network {
			node = &network.Node{Files: network.At(*cf.stateDir), StateDir: *cf.stateDir, Info: deviceInfo, Local: tlStore, Incidents: incidents}
		}
		if guiOn && *tf.addr != "" {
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
			name := consoleName(*tf.guiName)
			var cert *tls.Certificate
			scheme := "http"
			if *tf.guiTLS {
				var err error
				if cert, err = localcert.Load(filepath.Join(*cf.stateDir, "tls"), name); err != nil {
					return fmt.Errorf("certificate of the web console: %w", err)
				}
				scheme = "https"
			}
			if *tf.guiTrust {
				go trustConsole(ctx, cert)
			} else {
				go trustConsole(ctx, nil)
			}
			var devices timeline.Network
			if node != nil {
				devices = node
			}
			srv := timeline.NewServer(tlStore, *tf.addr, timeline.Options{
				Network:        devices,
				Name:           name,
				Cert:           cert,
				ExclusionsPath: exclPath, TimelinePath: file, DismissedPath: dismissedPath,
				SuggestMin: *bf.suggestAfter, Net: hostReg,
				DepsPath:            filepath.Join(*cf.stateDir, "db", "docs", "deps.json.gz"),
				VulnHistPath:        filepath.Join(*cf.stateDir, "db", "docs", "vulnhist.json.gz"),
				OnExclusionsChanged: loadExclusions,
				Signatures:          sigs,
				Perf:                perf,
				Auth:                auth,
				Settings:            settings,
				Apps:                applications,
				Incidents:           incidents,
				VulnScan:            *vf.scan,
				VulnScanHost:        *vf.scanHost,
				VulnNative:          *vf.native,
				VulnInterval:        *vf.interval,
				TrivyPath:           *vf.trivyPath,
				VulnAllowPull:       *vf.allowPull,
				VulnComposeRoot:     *vf.composeRoot,
				BrowserTrack:        *cf.trackBrowser,
				DNS:                 *cf.dns,
				BrowserPath:         filepath.Join(*cf.stateDir, "db", "docs", "browser.json.gz"),
			})
			if addr, e := srv.Start(ctx); e != nil && settings.restarted() {
				return fmt.Errorf("web console: %w", e) // undo the change that broke it
			} else if e != nil {
				slog.Warn("timeline web GUI", "err", e)
			} else {
				slog.Info("timeline web GUI", "url", scheme+"://"+addr)
				if _, port, e := net.SplitHostPort(addr); e == nil && name != "" {
					slog.Info("timeline web GUI, by name", "url", scheme+"://"+strings.TrimSuffix(net.JoinHostPort(name, port), map[string]string{"http": ":80", "https": ":443"}[scheme]))
				}
			}
		}
		slog.Info("timeline recording", "to", recordInfo, "memory", *tf.max)
	}

	settings.started()

	if newIncidents && tlStore != nil { // what happened before there were incidents
		if err := tlStore.RecentAlerts(time.Now().Add(-7*24*time.Hour), 50000, incidents.Add); err != nil {
			slog.Warn("the timeline could not be searched for incidents", "err", err)
		}
	}
	var nodeWG sync.WaitGroup
	defer nodeWG.Wait() // before the timeline is closed
	if node != nil {
		nodeCtx, stopNode := context.WithCancel(ctx)
		defer stopNode()
		nodeWG.Go(func() { node.Run(nodeCtx) })
	}
	incidents.OnOpen = func(i incident.Incident) {
		slog.Warn("incident", "id", i.ID, "severity", i.Severity, "title", i.Title)
	}

	// ---- automatic exclusion suggestions from the live alert stream
	var sugg *suggest.Tracker
	if *bf.suggest {
		sugg = suggest.NewTracker(*bf.suggestAfter)
	}

	// ---- alert consumer
	var alertWG sync.WaitGroup
	// Quarantine can take a while, and must not hold up the next alerts.
	fileActs := make(chan func() []response.Action, 256)
	alertWG.Add(1)
	go func() {
		defer alertWG.Done()
		for f := range fileActs {
			respond(f())
		}
	}()
	alertWG.Add(1)
	go func() {
		defer alertWG.Done()
		for a := range backlog.New(engine.Alerts(), maxAlertBacklog).Out() {
			tlStore.AppendAlert(a) // recorded even when excluded, for audit
			incidents.Add(&a)
			if a.Excluded {
				// A known false positive: show it, but marked INFO, and never
				// act on it. -show-excluded expands it to the full alert detail.
				if *cf.showExcluded {
					printer.Alert(a)
				} else {
					printer.AlertExcluded(a)
				}
				continue // suppressed: no response
			}
			printer.Alert(a)
			memScan.Suspect(&a)
			if c, ok := sugg.Observe(&a); ok {
				hint := excludeCommand(c)
				slog.Info("exclusion suggestion: rule keeps firing for one program; review and run the hint if benign",
					"rule", c.Rule, "exe", c.Exe, "comm", c.Comm, "parent", c.Parent, "count", c.Count, "hint", hint)
			}
			acts, file := resp.OnAlert(a)
			respond(acts)
			if file != nil {
				select {
				case fileActs <- file:
				default:
					slog.Warn("too many alerts to respond to: the file of one was left alone", "rule", a.Rule.ID, "exe", a.Exe)
				}
			}
		}
		close(fileActs)
	}()

	if enf != nil {
		prodWG.Add(1)
		go func() {
			defer prodWG.Done()
			if err := enf.Run(sensed); err != nil {
				slog.Error("enforcer reader stopped", "err", err)
			}
		}()
	}
	go func() { prodWG.Wait(); close(sensed) }()

	watch := hostwatch.New(procs, func(p proc.Process) bool {
		return p.PID == uint32(os.Getpid()) || p.Container != nil && !*cf.inContainers
	},
		func(m detect.Meta, f *detect.Finding, pid uint32) {
			h := hostHeader()
			if p, ok := procs.Get(pid); ok {
				h.PID, h.PPID, h.UID, h.EUID, h.Comm = p.PID, p.PPID, p.UID, p.EUID, p.Comm
			}
			engine.Raise(m, f, h)
		})
	dnsWatch := dnsnames.NewWatcher()

	// ---- what detections remember from before the restart (see also behavior.json)
	memoryPath := filepath.Join(*cf.stateDir, "db", "docs", "detections.json.gz")
	var remembered state.Doc
	if _, err := store.ReadJSONGz(memoryPath, &remembered); err != nil {
		slog.Warn("detections start over: their saved state is unreadable", "file", memoryPath, "err", err)
		remembered = state.Doc{}
	}
	memory := state.New(remembered)
	for _, r := range engine.Rules() {
		if p, ok := r.(state.Part); ok {
			memory.Add(p)
		}
	}
	memory.Add(dnsWatch)
	memory.Add(watch)
	if integMon != nil {
		memory.Add(integMon)
	}
	memory.Add(judge)
	if resp != nil && tlStore != nil && !judge.Learned() {
		old := response.NewJudge(*rsp.minAlerts, *rsp.learn)
		if err := tlStore.AlertHistory(50000, old.Learn); err != nil {
			slog.Warn("the timeline could not be used to learn how many alerts are usual", "err", err)
		} else if old.Learned() {
			judge.Adopt(old)
		}
	}
	if ready := judge.Ready(); resp != nil && time.Now().Before(ready) {
		slog.Info("response: learning how many alerts are usual; until then only the blocklist and kill-on act", "until", ready.Format("2006-01-02 15:04"))
	}
	saveMemory := func(d state.Doc) {
		if err := store.WriteJSONGz(memoryPath, d, 0); err != nil {
			slog.Warn("saving the state of detections", "err", err)
		}
	}

	integWG.Add(1)
	go func() { defer integWG.Done(); watch.Run(ctx) }()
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

	if memScan != nil {
		scanWG.Add(1)
		go func() { defer scanWG.Done(); memScan.Run(ctx) }()
	}
	if applications != nil {
		scanWG.Go(func() { applications.Run(ctx, time.Minute) })
	}
	if writtenScan != nil {
		scanWG.Go(func() { writtenScan.Run(ctx) })
	}
	if dir, ok := managedClamDir(*cf.stateDir, splitList(*sf.clamav)); ok && scanner != nil && *sf.clamUpdate > 0 {
		u := &clamUpdater{
			updater:  clamav.Updater{Dir: dir, Guard: &clamGuard{files, integMon}},
			interval: *sf.clamUpdate,
			stamp:    filepath.Join(*cf.stateDir, "clamav-checked"),
			reload: func() error {
				db, err := sigs.ReloadClam(func() (*clamav.DB, error) { return loadClam(splitList(*sf.clamav)) })
				if err != nil {
					return err
				}
				scanner.SetClam(db)
				n := scanner.Resweep(ctx, os.Getpid())
				slog.Info("new ClamAV signatures in use", "signatures", db.Len(), "running_programs_to_check", n)
				return nil
			},
		}
		scanWG.Add(1)
		go func() { defer scanWG.Done(); u.run(ctx) }()
	}

	var closing, restarting bool
	ctlReqs := make(chan controlReq)
	if *cf.ctlPath != "" {
		ctl, err := listenControl(*cf.ctlPath)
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
		perf.Stop() // reads from the sensors
		p.Close()   // closes the ring buffer; Run returns
		if enf != nil {
			enf.Close()
		}
	}
	sample := 2 * time.Second
	if *cf.statsEvery > 0 {
		sample = *cf.statsEvery
	}
	sampleTick := time.NewTicker(sample)
	gcTick := time.NewTicker(10 * time.Second)
	defer sampleTick.Stop()
	defer gcTick.Stop()

	var configured []string
	for _, sp := range cfg.SensitivePaths {
		configured = append(configured, sp.Prefix)
	}
	configured = append(configured, cfg.Sockets...)
	inConfigured := scan.UnderAny(configured)

	rates := detect.NewRateMonitor(engine, *cf.rateLimit)
	prevGlobal, _ := p.SyscallCounts()

	// A crash or power failure loses what detections noted since the last save.
	memoryTick := time.NewTicker(5 * time.Minute)
	defer memoryTick.Stop()
	var memoryWG sync.WaitGroup
	var lostAlerts uint64 // already reported
	engine.Start(ruleWorkers())
loop:
	for {
		select {
		case ev, ok := <-events.Out():
			if !ok {
				break loop
			}
			perf.Event()
			dns, _ := ev.(*event.DNS)
			if dns != nil {
				if p, ok := procs.Get(dns.PID); ok {
					dns.Program = p.Name()
				}
				nameTable.Learn(dns, time.Now())
			}
			if integMon != nil && integMon.FilterCanary(ev) {
				continue
			}
			h := ev.Hdr()
			containers.Observe(ev)
			if h.Container != nil && !*cf.inContainers {
				procs.Observe(ev)
				continue
			}
			if printEv[h.Type] && (*cf.pidFilter == 0 || h.PID == uint32(*cf.pidFilter)) {
				printer.Event(ev)
			}
			// Installing dependencies writes tens of thousands of files, which
			// nothing but the watch on the application asked for.
			if f, ok := ev.(*event.File); ok && apps.InDependencies(f.Path) && !inConfigured(f.Path) && (f.Path2 == "" || !inConfigured(f.Path2)) {
				procs.Observe(ev)
				continue
			}
			tlStore.AppendEvent(ev)
			engine.Handle(ev)
			if dns != nil && dns.AskedBy == "" { // else the program that asked is reported
				for _, o := range dnsWatch.Add(dns, dns.Who(), dns.Time) {
					engine.Raise(dnsMetas[o.Kind], &detect.Finding{Message: dns.Who() + ": " + o.Message, Key: dns.Who() + " " + o.Domain,
						Details: map[string]any{"domain": o.Domain}}, &dns.Header)
				}
			}
			if n, ok := ev.(*event.Net); ok && n.Dir == event.NetConnect {
				hostReg.Observe(n.Dst, n.DstPort, n.Protocol, n.PID, n.Comm, n.Time)
			}
			if scanner != nil && !closing {
				switch x := ev.(type) {
				case *event.Exec:
					scanner.SubmitExec(x)
				case *event.Syscall:
					scanner.SubmitModule(x)
				case *event.File:
					if writtenScan != nil {
						writtenScan.Observe(x)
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
			if *cf.statsEvery > 0 {
				if global, err := p.SyscallCounts(); err == nil {
					printer.Stats(global, prevGlobal, sample, r, procs.Len(), *cf.top)
					prevGlobal = global
				}
			}

		case <-gcTick.C:
			engine.GC()
			incidents.Save(time.Now())
			if n := engine.Lost(); n > lostAlerts {
				slog.Warn("too many alerts at once: some were lost", "count", n-lostAlerts)
				lostAlerts = n
			}
			if !closing {
				if *cf.dns {
					p.HookLibc()
				}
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
				if writtenScan != nil {
					writtenScan.LogStats()
				}
			}

		case <-memoryTick.C:
			memoryWG.Wait()
			d := memory.Doc()
			memoryWG.Go(func() { saveMemory(d) })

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

		case <-settings.restart:
			if !closing {
				slog.Info("restarting to apply the configuration")
				restarting = true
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
	engine.Close() // also finishes the last events, which the memory includes
	memoryWG.Wait()
	saveMemory(memory.Doc())
	alertWG.Wait()
	incidents.Save(time.Now())
	if restarting {
		return errRestart
	}
	return nil
}

// serviceUnit is the systemd unit that scripts/install.sh installs.
const serviceUnit = "/etc/systemd/system/perch.service"

// maxBacklog bounds the events that wait for the main loop. It handles more than
// 10,000 per second. Beyond this, the ring buffer fills up as well.
const maxBacklog = 400_000

// maxAlertBacklog bounds the alerts that wait to be recorded and responded to.
const maxAlertBacklog = 50_000

// ruleWorkers returns how many goroutines compare events with the YAML and
// Sigma rules. The main loop and the sensors' reader need a core as well, and the
// computer has other work to do.
func ruleWorkers() int { return min(max(runtime.GOMAXPROCS(0)/2, 1), 4) }

// newPerfMonitor measures what perch and its eBPF programs cost.
func newPerfMonitor(p *probe.Probe, enf *probe.Enforcer, sc *scan.Scanner, events *backlog.Queue[event.Event], dns bool) *perfmon.Monitor {
	cfg := perfmon.Config{
		Programs: p.StatPrograms(dns), Hooks: map[string]perfmon.Hook{}, Ring: p.Ring,
		Queue: func() (int, int) { return events.Len(), events.Limit() },
		Drops: p.Drops,
	}
	if enf != nil {
		cfg.Programs = append(cfg.Programs, enf.ProgramIDs()...)
		cfg.Drops = func() uint64 { return p.Drops() + enf.Drops() }
	}
	for name, s := range probe.Sections() {
		cfg.Hooks[name] = perfmon.Hook{Name: s[0], Attach: s[1]}
	}
	if sc != nil {
		cfg.Scans = func() (int, int, uint64) {
			used, size := sc.Queue()
			return used, size, sc.Dropped.Load()
		}
	}
	return perfmon.New(cfg)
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
	e := probe.WatchEmit
	return map[string]uint32{
		"ptrace":            e,
		"init_module":       e,
		"finit_module":      e,
		"delete_module":     e,
		"memfd_create":      e,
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

// folderPrefixes returns the prefixes of what is in the folders, also where
// links to them lead, since the kernel reports files by their real path.
func folderPrefixes(folders []string) []string {
	var out []string
	add := func(dir string) {
		if p := strings.TrimSuffix(dir, "/") + "/"; p != "/" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, dir := range folders {
		dir = filepath.Clean(dir)
		add(dir)
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			add(real)
		}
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

// dnsMetas are the alerts about DNS, by dnsnames.Kind.
var dnsMetas = []detect.Meta{
	dnsnames.Generated: {ID: "DNS_GENERATED_DOMAINS", Name: "Many random-looking domains looked up",
		Severity: detect.SevHigh, MITRE: []string{"T1568.002"}},
	dnsnames.Flux: {ID: "DNS_FAST_FLUX", Name: "Domain with constantly changing addresses",
		Severity: detect.SevMedium, MITRE: []string{"T1568.001"}},
	dnsnames.Tunnel: {ID: "DNS_TUNNEL", Name: "Data hidden in DNS lookups",
		Severity: detect.SevHigh, MITRE: []string{"T1071.004", "T1572", "T1048.003"}},
}

// consoleName makes name lead to the web console on this computer, and
// returns it, or "" if the console has to do without.
func consoleName(name string) string {
	if err := localname.Set(localname.HostsFile, name, net.IPv4(127, 0, 0, 1)); err != nil {
		slog.Warn("could not set the name of the web console in "+localname.HostsFile+"; use its address instead", "name", name, "err", err)
		return ""
	}
	return name
}

// trustConsole has this computer trust the certificate of the web console, or
// no longer, if cert is nil.
func trustConsole(ctx context.Context, cert *tls.Certificate) {
	if cert == nil {
		if changed, err := localcert.Distrust(ctx); err != nil {
			slog.Warn("could not take the certificate of the web console out of the trust store", "err", err)
		} else if changed {
			slog.Info("took the certificate of the web console out of the trust store")
		}
		return
	}
	if file, changed, err := localcert.Trust(ctx, cert); err != nil {
		slog.Warn("could not add the certificate of the web console to the trust store; browsers and other programs will warn about it", "err", err)
	} else if changed {
		slog.Info("added the certificate of the web console to the trust store", "file", file)
	}
}
