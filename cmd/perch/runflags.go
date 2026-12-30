package main

import (
	"flag"
	"time"

	"github.com/perch/perch/internal/config"
	"github.com/perch/perch/internal/timeline"
)

// This file groups the many `perch run` flags into cohesive clusters, each with
// its own struct and an add* constructor, mirroring addRuleFlags/addIntelFlags.
// A new flag also needs a place in settingGroups (settings.go).

// runFlags is every flag of `perch run`.
type runFlags struct {
	core      *coreFlags
	rules     *ruleFlags
	intel     *intelFlags
	scan      *scanFlags
	respond   *respondFlags
	integrity *integrityFlags
	attest    *attestFlags
	behavior  *behaviorFlags
	timeline  *timelineFlags
	vuln      *vulnFlags
	config    *string
}

func newRunFlags(h flag.ErrorHandling) (*flag.FlagSet, *runFlags) {
	fs := flag.NewFlagSet("run", h)
	return fs, &runFlags{
		core: addCoreFlags(fs), rules: addRuleFlags(fs), intel: addIntelFlags(fs), scan: addScanFlags(fs),
		respond: addRespondFlags(fs), integrity: addIntegrityFlags(fs), attest: addAttestFlags(fs),
		behavior: addBehaviorFlags(fs), timeline: addTimelineFlags(fs), vuln: addVulnFlags(fs),
		config: fs.String("config", config.DefaultPath, "configuration file; created with recommended settings if the default one is missing. Flags on the command line win over it ('' = none)"),
	}
}

// coreFlags controls output, collection and general behaviour.
type coreFlags struct {
	jsonOut      *bool
	showEvents   *string
	pidFilter    *uint
	minSev       *string
	disable      *string
	dedup        *time.Duration
	statsEvery   *time.Duration
	top          *int
	rateLimit    *float64
	extraWatch   *string
	extraPaths   *string
	listRules    *bool
	validate     *bool
	listFields   *string
	verbose      *bool
	stateDir     *string
	ctlPath      *string
	exclFile     *string
	showExcluded *bool
	resolveHosts *bool
	trackBrowser *bool
	inContainers *bool
	lsm          *bool
	dns          *bool
	network      *bool
}

func addCoreFlags(fs *flag.FlagSet) *coreFlags {
	return &coreFlags{
		jsonOut:      fs.Bool("json", false, "emit JSON lines instead of text"),
		showEvents:   fs.String("events", "", "raw event types to print: comma list of exec,exit,fork,net,dns,file,syscall,security,enforce or 'all'"),
		pidFilter:    fs.Uint("pid", 0, "only print raw events for this pid (alerts unaffected)"),
		minSev:       fs.String("min-severity", "low", "minimum alert severity: info|low|medium|high|critical"),
		disable:      fs.String("disable", "", "comma separated rule IDs to disable"),
		dedup:        fs.Duration("dedup", time.Minute, "suppress repeated identical alerts within this window"),
		statsEvery:   fs.Duration("stats", 0, "print syscall statistics at this interval (0 = off)"),
		top:          fs.Int("top", 8, "number of entries in statistics output"),
		rateLimit:    fs.Float64("syscall-rate", 100000, "SYSCALL_FLOOD threshold in syscalls/sec per process (0 = off)"),
		extraWatch:   fs.String("watch", "", "extra syscalls to emit as events (comma separated names)"),
		extraPaths:   fs.String("paths", "", "extra sensitive path prefixes to monitor for any access (comma separated)"),
		listRules:    fs.Bool("list-rules", false, "list detection rules and exit"),
		validate:     fs.Bool("validate", false, "load and validate -rules/-sigma, then exit (no root needed)"),
		listFields:   fs.String("list-fields", "", "print the fields rules can match for an event type (exec|exit|fork|net|dns|file|syscall|security|enforce|any) and exit"),
		verbose:      fs.Bool("v", false, "verbose logging"),
		stateDir:     fs.String("state-dir", defaultStateDir, "directory for quarantine, blocklist and intel cache"),
		ctlPath:      fs.String("control", defaultControlSocket, "control socket for \"perch stop\" ('' = off)"),
		exclFile:     fs.String("exclusions", "", "YAML exclusions (allowlist) file; suppresses matching alerts and response (default <state-dir>/exclusions.yml)"),
		showExcluded: fs.Bool("show-excluded", false, "print the full detail of excluded alerts (they are otherwise shown as a one-line INFO false-positive marker)"),
		resolveHosts: fs.Bool("resolve-hosts", true, "show the names of contacted remote hosts in the Hosts/Trends views, learned from the DNS answers that programs receive; perch sends no DNS requests for this"),
		trackBrowser: fs.Bool("browser", false, "track URLs visited from browsers: read the users' browser history (Chrome/Chromium/Edge/Brave/Vivaldi/Opera, Firefox) and serve them in the GUI (sensitive personal data; off by default)"),
		lsm:          fs.Bool("lsm", true, "observe through the BPF LSM where the kernel has it; =false uses fentry and kprobes, which also see what another security module (AppArmor, SELinux) then denies"),
		network:      fs.Bool("network", true, "take part in the network of devices, once it is set up with perch network create or join"),
		dns:          fs.Bool("dns", true, "record which program looks up which name in DNS, and the answer; =false keeps this out of the timeline, but rules on DNS then cannot fire or name the program"),
		inContainers: fs.Bool("containers", true, "watch processes in containers too; =false ignores them entirely, blocklist included"),
	}
}

// scanFlags controls on-execution image scanning.
type scanFlags struct {
	enabled    *bool
	sweep      *bool
	verifyPkgs *bool
	yara       *string
	clamav     *string
	clamUpdate *time.Duration
	memory     *bool
	memoryIntv *time.Duration
	workers    *int
	maxSize    *int64
	exclude    *string
	written    *bool
	webPaths   *string
	apps       *bool
	appDefs    *string
}

func addScanFlags(fs *flag.FlagSet) *scanFlags {
	return &scanFlags{
		enabled:    fs.Bool("scan", true, "hash and inspect every executed image (intel hashes, YARA, package integrity, packers)"),
		sweep:      fs.Bool("sweep", true, "scan the images of already running processes at startup"),
		verifyPkgs: fs.Bool("verify-packages", true, "check executed system binaries against the dpkg/rpm database"),
		yara:       fs.String("yara", "", "YARA rule files or directories (comma separated; needs a -tags yara build)"),
		clamav:     fs.String("clamav", "", "ClamAV signature databases: .cvd/.cld, .hdb/.hsb, .ndb, .ldb (comma-separated files or dirs)"),
		clamUpdate: fs.Duration("clamav-update", 6*time.Hour, "how often to look for new versions of the ClamAV databases in <state-dir>/clamav, which are then used at once (0 = never)"),
		memory:     fs.Bool("memory-scan", true, "look for YARA and ClamAV signatures in code that running programs have only in memory (unpacked, decrypted or injected); =false turns it off"),
		memoryIntv: fs.Duration("memory-scan-interval", 10*time.Minute, "how often to check the memory of all programs (0 = only of those that raised an alert)"),
		workers:    fs.Int("scan-workers", 2, "concurrent file scanners"),
		maxSize:    fs.Int64("scan-max-size", 128<<20, "largest file (bytes) to hash/YARA-scan"),
		exclude:    fs.String("scan-exclude", "", "path prefixes not to scan (comma separated)"),
		written:    fs.Bool("scan-written", true, "scan files written to web folders (-web-paths) and to places that make programs start, such as cron, systemd and shell profiles"),
		apps:       fs.Bool("applications", true, "find the applications that bind sockets, and scan what is written to the folders of web applications"),
		appDefs:    fs.String("application-definitions", "", "folder with your own YAML definitions of applications (default <state-dir>/applications)"),
		webPaths:   fs.String("web-paths", "/var/www,/srv/www,/srv/http,/usr/share/nginx/html", "folders of web sites, whose files are scanned when they are written (comma separated)"),
	}
}

// respondFlags controls active response and self-protection.
type respondFlags struct {
	actions   *string
	preview   *bool
	minAlerts *int
	learn     *time.Duration
	killOn    *string
	minSev    *string
	exclude   *string
	protect   *bool
	enforce   *bool
}

func addRespondFlags(fs *flag.FlagSet) *respondFlags {
	return &respondFlags{
		actions:   fs.String("respond", "", "what to do about processes that raise unusually many alerts: comma list of kill (end the process and all that it started), quarantine (move its file away), block (keep its file from running again). Genuine files of packages are left alone (off by default)"),
		preview:   fs.Bool("respond-preview", true, "record \"would kill\" and \"would quarantine\" on the timeline for what -respond would do if it were turned on"),
		minAlerts: fs.Int("respond-min-alerts", 3, "-respond acts on a process only after more alerts than this within an hour, and more than is usual for the program and the computer. Alerts also count for the shells that led to the process"),
		learn:     fs.Duration("respond-learn", 7*24*time.Hour, "how long to learn how many alerts are usual before -respond acts; alerts already on the timeline count"),
		killOn:    fs.String("kill-on", "", "rule IDs of which a single alert ends the process at once, at any severity (needs -respond kill)"),
		minSev:    fs.String("respond-severity", "high", "-respond acts on a process only if at least one of its alerts, of any rule, has this severity"),
		exclude:   fs.String("respond-exclude", "", "path prefixes never killed/quarantined (comma separated)"),
		protect:   fs.Bool("protect", false, "BPF LSM self-protection: deny signals, ptrace and writes to perch's process and files"),
		enforce:   fs.Bool("enforce", true, "load the BPF LSM blocker when -respond block or a blocklist is used"),
	}
}

// integrityFlags controls the periodic tamper checks.
type integrityFlags struct {
	enabled  *bool
	interval *time.Duration
	ima      *bool
}

func addIntegrityFlags(fs *flag.FlagSet) *integrityFlags {
	return &integrityFlags{
		enabled:  fs.Bool("integrity", true, "periodic tamper checks: own files, canary, BPF programs, kprobes, taint, hidden modules/processes"),
		interval: fs.Duration("integrity-interval", 30*time.Second, "interval of the integrity checks"),
		ima:      fs.Bool("ima", true, "with -integrity, consume the kernel IMA measurement log to detect files re-measured with a changed hash (no-op where IMA is unavailable)"),
	}
}

// attestFlags controls the forward-secure dead-man's-switch heartbeat.
type attestFlags struct {
	enabled        *bool
	interval       *time.Duration
	seedFile       *string
	syslog         *string
	syslogInsecure *bool
}

func addAttestFlags(fs *flag.FlagSet) *attestFlags {
	return &attestFlags{
		enabled:        fs.Bool("attest", false, "emit a forward-secure, hash-chained heartbeat of perch's state to an out-of-band sink (dead-man's-switch: silence or divergence is the alarm)"),
		interval:       fs.Duration("attest-interval", time.Minute, "interval between heartbeat beats"),
		seedFile:       fs.String("attest-seed-file", "", "file with the hex heartbeat seed; if unset a seed is generated and logged once (copy it to the verifier)"),
		syslog:         fs.String("attest-syslog", "", "also send heartbeats to this remote syslog collector host:port over TLS"),
		syslogInsecure: fs.Bool("attest-syslog-insecure", false, "use plaintext TCP for -attest-syslog (trusted local relay only)"),
	}
}

// behaviorFlags controls the behavioural baseline analytics and auto-suggestions.
type behaviorFlags struct {
	enabled      *bool
	state        *string
	minObs       *uint64
	minAge       *time.Duration
	stallSpan    *time.Duration
	suggest      *bool
	suggestAfter *int
}

func addBehaviorFlags(fs *flag.FlagSet) *behaviorFlags {
	return &behaviorFlags{
		enabled:      fs.Bool("behavior", true, "behavioural analytics: learn a per-executable baseline and flag novel child processes and outbound ports"),
		state:        fs.String("behavior-state", "", "behavioural baseline file (default <state-dir>/behavior.json)"),
		minObs:       fs.Uint64("behavior-min-obs", 30, "observations before a program's baseline is trusted (warm-up)"),
		minAge:       fs.Duration("behavior-min-age", 15*time.Minute, "age before a program's baseline is trusted (warm-up)"),
		stallSpan:    fs.Duration("behavior-stall-span", 0, "flag a program whose activity plateaus just below the maturity threshold for this long as possible slow-and-low evasion (0 = default MinAge*16; negative disables)"),
		suggest:      fs.Bool("suggest-exclusions", true, "log an exclusion suggestion when a non-malware rule repeatedly fires for the same program"),
		suggestAfter: fs.Int("suggest-threshold", 25, "alerts for the same (rule, program) before a suggestion is logged"),
	}
}

// timelineFlags controls the durable timeline database and its web GUI.
type timelineFlags struct {
	enabled     *bool
	gui         *bool
	guiAuth     *bool
	guiUser     *string
	guiName     *string
	guiTLS      *bool
	guiTrust    *bool
	addr        *string
	dir         *string
	file        *string
	compress    *bool
	max         *int
	maxFileSize *int64
	segSize     *int64
	keepBytes   *int64
	maxAge      *time.Duration
	archive     *bool
}

func addTimelineFlags(fs *flag.FlagSet) *timelineFlags {
	return &timelineFlags{
		enabled:     fs.Bool("timeline", false, "record every event, alert and response to the durable timeline database (headless; use -gui to also serve the web console)"),
		gui:         fs.Bool("gui", false, "serve the local web console (implies -timeline recording); in GUI mode stdout carries application logs, and the live detection feed goes to the console instead of the terminal"),
		guiAuth:     fs.Bool("gui-auth", true, "require the system password of the user who started perch to use the web console"),
		guiUser:     fs.String("gui-user", "", "the one account that can sign in to the web console (default: the user who started perch, also through sudo; root for a system service)"),
		guiName:     fs.String("gui-name", "perch.local", "name of the web console on this computer, as in https://perch.local:7117; perch adds it to /etc/hosts ('' = no name, and take it out again)"),
		guiTLS:      fs.Bool("gui-tls", true, "serve the web console over HTTPS, with a certificate and key that perch makes for this computer in <state-dir>/tls"),
		guiTrust:    fs.Bool("gui-trust", true, "add the certificate of the web console (never its key) to the trust store of the operating system; false takes it out again"),
		addr:        fs.String("timeline-addr", "127.0.0.1:7117", "address and port of the web console (requires -gui; '' = do not serve). Only the port can be changed: the console is never reachable from other computers"),
		dir:         fs.String("timeline-dir", "", "embedded database directory for the timeline (default <state-dir>/db/timeline); segments are gzip-compressed and rotated"),
		file:        fs.String("timeline-file", "", "legacy single-file NDJSON path instead of the database ('-' disables disk persistence); overrides -timeline-dir"),
		compress:    fs.Bool("timeline-compress", false, "gzip the on-disk timeline (legacy file mode; also implied when -timeline-file ends in .gz)"),
		max:         fs.Int("timeline-max", 50000, "without the database (-timeline-file) only: events kept in memory for the GUI. With it, the GUI reads the database and nothing is kept"),
		maxFileSize: fs.Int64("timeline-max-size", 512<<20, "legacy file mode: rotate the timeline file past this many bytes (one .1 kept)"),
		segSize:     fs.Int64("timeline-segment-size", 16<<20, "database mode: seal and rotate a segment past this many (uncompressed) bytes"),
		keepBytes:   fs.Int64("timeline-keep-bytes", timeline.DefaultKeepBytes, "database mode: rotate the live database past this many bytes, dropping (or archiving) the oldest events; an event takes about 1 KiB, so the default holds well over 1,000,000"),
		maxAge:      fs.Duration("timeline-max-age", 0, "database mode: drop (or archive) segments whose newest record is older than this (0 = no age limit)"),
		archive:     fs.Bool("timeline-archive", false, "database mode: fold pruned segments into monthly .tar.gz archives instead of deleting them"),
	}
}

// vulnFlags controls background vulnerability scanning.
type vulnFlags struct {
	scan        *bool
	scanHost    *bool
	native      *bool
	interval    *time.Duration
	trivyPath   *string
	allowPull   *bool
	composeRoot *string
}

func addVulnFlags(fs *flag.FlagSet) *vulnFlags {
	return &vulnFlags{
		scan:        fs.Bool("vuln-scan", false, "periodically scan container images (and -vuln-scan-host packages) for known vulnerabilities; results persist and appear in the GUI"),
		scanHost:    fs.Bool("vuln-scan-host", true, "vulnerability-scan the host's own system packages by version (with -vuln-scan); set =false to scan container images only"),
		native:      fs.Bool("vuln-native", false, "force pure-Go image extraction over the container socket instead of using trivy for the image SBOM (OSV is always the matcher; the offline index in <state-dir>/vulndb is synced automatically)"),
		interval:    fs.Duration("vuln-interval", 6*time.Hour, "how often the background vulnerability scan runs"),
		trivyPath:   fs.String("trivy-path", "", "path to the trivy binary used for the image SBOM (default: 'trivy' on PATH; ignored with -vuln-native)"),
		allowPull:   fs.Bool("vuln-allow-pull", false, "let trivy's SBOM step pull images from a remote registry when absent locally (default: scan only local images)"),
		composeRoot: fs.String("vuln-compose-root", "", "also scan docker-compose services under this directory on each background scan (build-context lockfiles + already-local referenced images; never builds or pulls); empty = off"),
	}
}
