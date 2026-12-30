# perch reference

Every command, flag, detection and design detail. For what perch is and how it works, start with the [README](../README.md).

- [Requirements](#requirements)
- [Build & run](#build--run)
- [ATT&CK rule pack](#attck-rule-pack)
- [File scanning, YARA and package integrity](#file-scanning-yara-and-package-integrity)
- [Process memory](#process-memory)
- [ClamAV signatures](#clamav-signatures)
- [Threat intelligence](#threat-intelligence)
- [Active response](#active-response)
- [Self-protection and integrity](#self-protection-and-integrity)
- [Behavioural analytics (statistical baselines)](#behavioural-analytics-statistical-baselines)
- [Restarts and reboots](#restarts-and-reboots)
- [Containers](#containers)
- [Exclusions (allowlist)](#exclusions-allowlist)
- [Timeline and web GUI](#timeline-and-web-gui)
- [Custom detections in YAML](#custom-detections-in-yaml)
- [Built-in detections](#built-in-detections)
- [Layout](#layout)
- [Design notes & limitations](#design-notes--limitations)

## Requirements

- Linux ≥ 5.8 with BTF (`/sys/kernel/btf/vmlinux`), x86_64
- Build: Go ≥ 1.25, clang, bpftool (only to regenerate `bpf/vmlinux.h`)
- Run: root, or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_RESOURCE`

No tracefs or debugfs is needed: tracepoints are attached as BTF raw tracepoints.

## Build & run

```sh
make vmlinux     # once per kernel (CO-RE makes the binary portable afterwards)
make build       # go generate (clang → BPF object + Go bindings) + go build
sudo ./scripts/install.sh   # or: make install; also starts perch as a service
```

`scripts/install.sh` installs the binary to `/usr/local/bin/perch`, creates `/var/lib/perch` with its directories, copies the shipped rules, the YARA rules and the SigmaHQ Linux rules there (from `sigma/sigma`, or downloaded if that clone is absent), and creates `/etc/perch/perch.yml`. Add `--clamav` to download the ClamAV signatures too, `--no-sigma` to leave Sigma out. To upgrade, run it again: your configuration, data and own rules stay, and a shipped rule you edited is kept as `FILE.bak`.

**Service.** On a computer with systemd the script also installs `/etc/systemd/system/perch.service`, enables it and starts it. If perch does not keep running for a few seconds, the script shows its last messages and fails.

- An upgrade stops the service, replaces the unit, and starts it again, also when the upgrade fails halfway. If you disabled the service and it is not running, it stays off. A perch you started by hand has to be stopped first (`sudo perch stop`).
- systemd restarts perch 5 seconds after a crash or a kill, as often as needed. It does not after `perch stop` or `systemctl stop`; use `sudo systemctl start perch` to start it again.
- Your own changes belong in a drop-in (`sudo systemctl edit perch`), because the unit file is replaced on upgrades.
- The web console accepts the password of whoever ran the script with `sudo`, noted in `perch.service.d/console.conf`. `gui-user` in `perch.yml` takes precedence.
- `--no-start` installs without starting, `--no-service` leaves systemd alone. With `DESTDIR`, the unit is only copied.

To run without installing: `sudo ./bin/perch run -config '' -rules rules`.

On Debian/Ubuntu: `apt install golang clang llvm libbpf-dev bpftool libyara-dev pkg-config`.

**The default `make build` is the full build and includes YARA** (cgo + libyara). If you need a dependency-free, pure-Go binary on a host without libyara, use `make build-pure` instead — every other feature is identical, only YARA scanning is stubbed out (`-yara` then reports that YARA is not compiled in). `make build-yara` is kept as an alias of the default build.

Blocking executables and `-protect` need the BPF LSM: the kernel must have `CONFIG_BPF_LSM=y` and `bpf` in its active LSM list (`cat /sys/kernel/security/lsm`; add `lsm=...,bpf` to the kernel command line if missing). Without it, perch falls back to killing blocked images on exec.

### Commands

| command | |
|---|---|
| `perch [run]` | monitor the host (default) |
| `perch config init\|check [-config FILE]` | create or validate the configuration file |
| `perch scan [-yara DIR] [-intel FILE] [-procs] PATH…` | on-demand scan of files or running processes; exit code 2 if anything is flagged |
| `perch quarantine list\|add PATH\|restore ID [-to P]\|delete ID` | manage quarantined files |
| `perch block list\|add -path P [-hash]\|add -sha256 H\|remove V\|export FILE\|import FILE` | manage the executable blocklist (a running monitor picks up changes within 10s); `export`/`import` move entries as JSON, and `import` also reads a plain list of SHA-256s or absolute paths |
| `perch exclude list\|add\|remove ID\|INDEX\|test\|suggest [-apply]\|bundle [-apply]` | manage the allowlist; `remove` takes an ID or a list index; `suggest` proposes exclusions from recurring benign alerts, `bundle` consolidates path exclusions that share a directory |
| `perch intel update\|stats\|lookup VALUE…` | download feeds, show counts, look up an IP/domain/URL/hash |
| `perch deps [-json] [-no-images] [-no-crictl] [-no-containerd] [-vuln [-vuln-host] [-native] [-pull]] [-lockfiles DIR] [-compose DIR]` | inventory system packages (dpkg/rpm/apk/pacman) and container images (docker/podman/containerd/cri); with `-vuln`, scan images (and with `-vuln-host`, the host packages) for known CVEs — OSV is always the matcher; images are enumerated by trivy's SBOM when present (local images only unless `-pull`), else by a pure-Go socket reader, and `-native` forces the pure-Go reader; `-lockfiles` scans language dependency lockfiles (npm `package-lock.json`, PyPI `requirements.txt`, Go `go.sum`) against the offline OSV index; `-compose` discovers docker-compose files and scans each service passively — its build-context lockfiles and any already-local image it references — without ever building or pulling |
| `perch vulndb sync\|info [-dir DIR] [-ecosystems LIST] [-force]` | manage the embedded scanner's offline OSV database (`sync` downloads it, `info` shows what is cached); `sync` refuses a download whose advisory count collapses vs. the last good index unless `-force` |
| `perch browser [-json] [-domains] [-user U] [-since DUR] [-limit N]` | list the URLs visited from browsers (Chrome/Chromium/Edge/Brave/Vivaldi/Opera and Firefox), read from their on-disk history; `-domains` aggregates by site |
| `perch mitre [-gaps] [-layer FILE]` | ATT&CK coverage report or Navigator layer |
| `perch rules keygen\|sign\|verify` | signed provenance for rule packs: `keygen` mints an ed25519 keypair, `sign` writes a manifest of per-file SHA-256 signed with it, `verify` checks a pack against it; load-time enforcement via `perch run -rules-pubkey` (fails closed on a changed, missing or planted rule file) |
| `perch-beacon enroll\|run\|verify\|watch` | standalone dead-man's-switch heartbeat for hosts without the eBPF sensor (e.g. a Raspberry Pi): `enroll` mints a seed, `run` emits a forward-secure signed liveness/integrity beacon to syslog/file, `verify` replays a chain and alarms on a break or silence, `watch` continuously watches a peer's chain for mutual watch (two hosts guard each other) and alarms on silence or tamper. Build with `make beacon-tpm` to add `run -tpm`, which folds a TPM PCR quote (unforgeable by a ring-0 adversary) into each heartbeat, and makes `verify` check those quotes (pin AK + PCR digest, TOFU) |
| `perch report [-timeline FILE] [-top N] [-json]` | summarise a timeline NDJSON file: record/kind/severity counts, time span, and the top rules and processes (read-only; safe against a live file) |
| `perch ps [-tree] [-sort cpu\|mem\|pid\|threads] [-n N]` | snapshot the live process tree from `/proc` (pid, ppid, user, state, threads, RSS, CPU, command) |
| `perch incidents [-all] [-id N] [-json]` | list the [incidents](#incidents), or the signals of one |
| `perch network create\|invite\|join\|status\|remove\|leave` | set up a [network of devices](#network-of-devices), whose main device shows the alerts of all |
| `perch apps [-files] [-json] [-definitions DIR]` | list the [exposed applications](#exposed-applications): all that bind sockets, and their folders; also tries out your own definitions |
| `perch doctor` | preflight readiness checks: root/caps, kernel, BPF LSM, inotify budget, sensitive-path capacity, YARA, tracefs; non-zero exit on a hard failure |
| `perch version [-json]` | print build version, VCS revision, Go toolchain and whether YARA is compiled in |
| `perch stop` | stop a running monitor through its control socket (needed with `-protect`) |

### Configuration file

perch reads `/etc/perch/perch.yml` (another file with `-config FILE`, none with `-config ''`). Each line is a flag without its dash:

```yaml
rules:
  - /var/lib/perch/rules/
gui: true
protect: true
dedup: 5m
```

- **Order.** Flags on the command line win over the file, and the file wins over the built-in defaults.
- **First start.** If the default file is missing, perch creates it with recommended settings: rules, Sigma, YARA and ClamAV from `/var/lib/perch`, the web console, the timeline, `protect`, `vuln-scan` and `browser`. This also happens when you pass flags. `browser` reads the browsing history of the users on the machine; turn it off if you don't want that.
- **Mistakes.** An unknown setting or a bad value stops perch from starting. Rule and signature paths that don't exist are skipped with a warning. A file that other users can write is refused.
- **Settings tab.** The web console shows every setting and edits this file, keeping your comments. A change applies after a restart, which the tab offers: perch restarts in place with the same PID, and monitoring pauses for a few seconds. If perch cannot start with the new settings, it goes back to the previous ones, keeps yours in `perch.yml.rejected`, and shows the reason. Settings given on the command line are shown but locked. Without sign-in (`gui-auth: false`) the tab is read-only.
- **Commands.** `perch config init` creates the file if it is missing; `perch config check` validates it.

### Flags

`perch run` has many flags, grouped in the source (`cmd/perch/runflags.go`) into cohesive clusters — one `fooFlags` struct and `add*` constructor each, mirroring `addRuleFlags`/`addIntelFlags`:

| cluster | flags |
|---|---|
| **scan** (`scanFlags`) | `-scan` `-sweep` `-memory-scan` `-memory-scan-interval` `-verify-packages` `-yara` `-clamav` `-clamav-update` `-scan-workers` `-scan-max-size` `-scan-exclude` `-scan-written` `-web-paths` `-applications` `-application-definitions` |
| **respond** (`respondFlags`) | `-respond` `-respond-preview` `-respond-min-alerts` `-respond-severity` `-respond-learn` `-kill-on` `-respond-exclude` `-protect` `-enforce` |
| **integrity** (`integrityFlags`) | `-integrity` `-integrity-interval` `-ima` |
| **attest** (`attestFlags`) | `-attest` `-attest-interval` `-attest-seed-file` `-attest-syslog` `-attest-syslog-insecure` |
| **behavior** (`behaviorFlags`) | `-behavior` `-behavior-state` `-behavior-min-obs` `-behavior-min-age` `-behavior-stall-span` `-suggest-exclusions` `-suggest-threshold` |
| **timeline** (`timelineFlags`) | `-timeline` `-gui` `-gui-auth` `-gui-user` `-gui-name` `-gui-tls` `-gui-trust` `-timeline-addr` `-timeline-dir` `-timeline-file` `-timeline-compress` `-timeline-max` `-timeline-max-size` `-timeline-segment-size` `-timeline-keep-bytes` `-timeline-max-age` `-timeline-archive` |
| **vuln** (`vulnFlags`) | `-vuln-scan` `-vuln-scan-host` `-vuln-native` `-vuln-interval` `-trivy-path` `-vuln-allow-pull` `-vuln-compose-root` |
| **core** (`coreFlags`) | `-config` `-json` `-events` `-pid` `-min-severity` `-disable` `-dedup` `-stats` `-top` `-syscall-rate` `-watch` `-paths` `-list-rules` `-validate` `-list-fields` `-v` `-lsm` `-state-dir` `-control` `-exclusions` `-containers` `-show-excluded` `-resolve-hosts` `-browser` |
| rules / intel | `addRuleFlags` / `addIntelFlags` (`-rules` `-sigma` …, `-intel` `-intel-url` …) |

Detailed per-flag reference:

| flag | default | |
|---|---|---|
| `-config` | `/etc/perch/perch.yml` | configuration file, see above (`''` = none) |
| `-events` | none | also print raw events: `exec,exit,fork,net,dns,file,syscall,security,enforce` or `all` |
| `-pid` | 0 | only print raw events for this pid |
| `-json` | false | JSON lines (`kind` = `alert` / `event` / `stats`) |
| `-min-severity` | low | `info\|low\|medium\|high\|critical` |
| `-disable` | | comma-separated rule IDs to turn off |
| `-containers` | true | watch processes in containers too; `=false` ignores them entirely, including for the blocklist |
| `-dns` | true | record which program looks up which name in DNS, with the answer (shows which sites people visit; `=false` turns it off) |
| `-lsm` | true | observe through the BPF LSM where the kernel has it; `=false` uses fentry and kprobes (see [limitations](#design-notes--limitations)) |
| `-exclusions` | `<state-dir>/exclusions.yml` | YAML allowlist that suppresses matching alerts and response (hot-reloaded) |
| `-show-excluded` | false | print the full detail of excluded alerts (otherwise shown as a one-line INFO false-positive marker; never any response) |
| `-dedup` | 1m | suppress repeats of the same (rule, key) |
| `-stats` | 0 (off) | print top syscalls / processes at this interval |
| `-syscall-rate` | 100000 | per-process syscalls/s threshold for `SYSCALL_FLOOD` |
| `-watch` | | extra syscalls to emit as events, e.g. `-watch unshare,setns` |
| `-paths` | | extra sensitive path prefixes, e.g. `-paths /opt/app/secrets/` |
| `-rules` | | YAML rule files/directories (see [RULES.md](../RULES.md)), e.g. `-rules rules` for the shipped packs |
| `-sigma` | | Sigma rule files/directories; unsupported rules are skipped |
| `-no-builtin` | false | run only YAML/Sigma rules |
| `-validate` | | validate `-rules`/`-sigma` and exit (no root needed) |
| `-list-fields` | | fields available to YAML rules for an event type |
| `-list-rules` | | print the rule table |
| **scanning** | | |
| `-scan` | true | hash and inspect every executed image (and the script, for shebang scripts) |
| `-sweep` | true | also scan the images of processes already running at startup |
| `-memory-scan` | true | look for signatures in code that programs have only in memory; `false` turns it off |
| `-memory-scan-interval` | 10m | how often to check all programs; 0 = only those that raised an alert |
| `-yara` | | YARA rule files/directories, e.g. `rules/yara` (built in by default; absent only in `make build-pure`) |
| `-clamav` | | ClamAV databases (files or directories) |
| `-clamav-update` | 6h | how often to look for new versions of those in `<state-dir>/clamav`; 0 = never |
| `-verify-packages` | true | check executed system binaries against dpkg md5sums / `rpm -V` |
| `-scan-workers` `-scan-max-size` `-scan-exclude` | 2, 128 MiB, | scanner tuning |
| `-scan-written` | true | scan files written to web folders and startup locations, see [Written files](#written-files) |
| `-web-paths` | `/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html` | folders of web sites |
| `-applications` | true | find applications and their folders, see [Applications](#exposed-applications) |
| `-application-definitions` | `<state-dir>/applications` | folder with your own definitions |
| **threat intel** | | |
| `-intel` | | IoC files/dirs: STIX 2.1 bundles, MISP event JSON, OTX pulse JSON, text/CSV lists |
| `-intel-url` | | feeds to download (cached in the state dir, refreshed every `-intel-refresh`) |
| `-otx-key-file` | | AlienVault OTX API key file; or set `OTX_API_KEY` |
| `-otx-days` `-intel-refresh` | 90, 1h | first OTX sync window, refresh interval |
| **response** (all off by default) | | |
| `-respond` | | `kill,quarantine,block`: what to do about processes that raise unusually many alerts, see [Active response](#active-response) |
| `-respond-preview` | true | record what `-respond` would do where it is off (`would kill`, `would quarantine`) |
| `-respond-min-alerts` | 3 | a process needs more alerts than this within an hour, and more than usual |
| `-respond-severity` | high | at least one of these alerts needs this severity |
| `-respond-learn` | 168h | how long to learn what is usual before acting |
| `-kill-on` | | rule IDs of which a single alert ends the process (with `-respond kill`) |
| `-respond-exclude` | | path prefixes that are never killed or quarantined |
| `-protect` | false | BPF LSM self-protection: deny signals, ptrace and writes to perch's binary and rules |
| `-state-dir` | /var/lib/perch | quarantine, blocklist, intel cache, contacted-host registry (`hosts.json`), dependency inventory (`deps.json`) |
| **integrity** | | |
| `-integrity` | true | own-file hashes, canary heartbeat, BPF program/kprobe inventory, kernel taint, hidden modules/processes |
| `-integrity-interval` | 30s | |
| `-attest` | false | emit a forward-secure, hash-chained heartbeat of perch's state to an out-of-band sink (dead-man's-switch: silence or divergence is the alarm) |
| `-attest-interval` | 1m | time between heartbeats |
| `-attest-seed-file` | (none) | file with the hex heartbeat seed; if unset a seed is generated and logged once (copy it to the verifier) |
| `-attest-syslog` | (none) | also stream heartbeats to this remote syslog collector `host:port` over TLS |
| `-attest-syslog-insecure` | false | use plaintext TCP for `-attest-syslog` (trusted local relay only) |
| `-network` | true | take part in the [network of devices](#network-of-devices), once this device has created or joined one |
| `-control` | /run/perch.sock | root-only control socket for `perch stop` |
| **timeline** | | |
| `-timeline` | false | record every event, alert and response to the durable timeline database (headless; add `-gui` to also serve the console) |
| `-gui` | false | serve the local web console (implies `-timeline`). In GUI mode the terminal (stdout) shows **application logs**, and the live detection feed is kept off the terminal — it is recorded and shown in the console instead |
| `-gui-auth` | true | require the system password of the user who started perch to use the console (`=false` opens it to every local user) |
| `-gui-user` | who started perch | the one account that can sign in; set it when perch runs as a system service, where the default is root |
| `-gui-name` | perch.local | name of the console on this computer: perch adds it to `/etc/hosts`. `''` = no name, and take it out again |
| `-gui-tls` | true | serve the console over HTTPS with a certificate that perch makes for this computer |
| `-gui-trust` | true | add that certificate (never its key) to the trust store of the operating system; `false` takes it out again |
| `-timeline-addr` | 127.0.0.1:7117 | address and port of the console (requires `-gui`; `''` = do not serve). Only the port can be changed: it is never reachable from other computers |
| `-timeline-dir` | `<state-dir>/db/timeline` | embedded SQLite database directory (live DB + gzip-compressed archive mini-databases) |
| `-timeline-file` | (unset) | legacy single-file NDJSON path instead of the database (`-` = memory only); overrides `-timeline-dir` |
| `-timeline-max` | 50000 | only without the database (`-timeline-file`): events kept in memory for the GUI. With the database nothing is kept in memory |
| `-timeline-segment-size` | 16 MiB | database mode: seal and rotate a segment past this many uncompressed bytes |
| `-timeline-keep-bytes` | 2 GiB | database mode: rotate the live database past this size, dropping (or archiving) the oldest events. An event takes about 1 KiB, so the default holds well over 1,000,000; use 12884901888 (12 GiB) for about 10,000,000 |
| `-timeline-max-age` | 0 (off) | database mode: drop/archive segments whose newest record is older than this |
| `-timeline-archive` | false | database mode: fold pruned segments into monthly `.tar.gz` archives instead of deleting them |
| `-timeline-max-size` | 512 MiB | legacy file mode: rotate the NDJSON file past this (one `.1` kept) |
| `-vuln-scan` | false | periodically vulnerability-scan container images (results persist, shown in the GUI) |
| `-vuln-scan-host` | true | with `-vuln-scan`, vulnerability-scan the host's system packages by version (`=false` to scan container images only) |
| `-vuln-native` | false | force pure-Go image extraction instead of trivy's SBOM (OSV is always the matcher; auto-syncs an offline DB to `<state-dir>/vulndb`) |
| `-vuln-interval` | 6h | how often the background vulnerability scan runs |
| `-trivy-path` | (PATH) | path to the trivy binary, used only to produce the image SBOM |
| `-vuln-allow-pull` | false | let trivy's SBOM step pull an image from a registry when absent locally (default: scan only local images) |
| `-vuln-compose-root` | (off) | with `-vuln-scan`, also scan docker-compose services under this directory each run — build-context lockfiles + already-local referenced images; never builds or pulls |
| `-browser` | false | track URLs visited from browsers (reads users' browser history into the GUI's **Browsing** tab; sensitive personal data, off by default) |

```sh
sudo ./bin/perch -events exec,net -stats 10s
sudo ./bin/perch -json | jq 'select(.kind=="alert" and .severity=="CRITICAL")'
```

## ATT&CK rule pack

`rules/attack/` contains 279 YAML rules, organised by tactic (initial access, execution, persistence, privilege escalation, stealth and defense impairment, credential access, discovery, lateral movement, collection, command and control, exfiltration, impact). Together with the built-in rules they cover every technique ATT&CK v20.1 lists for Linux and containers, except 24 that cannot be seen from the host; the report gives the reason for each. Covered means that at least one common way to use the technique is detected, not every way. Several rules also match everyday work (they say so in their description): tune them with exclusions. Load them with `-rules rules`. Check what is covered, including the built-in, scanner and integrity rules, with:

```sh
perch mitre -rules rules            # per-tactic report
perch mitre -rules rules -gaps      # include uncovered techniques
perch mitre -rules rules -sigma ~/sigma/rules/linux -layer layer.json   # ATT&CK Navigator
```

## File scanning, YARA and package integrity

With `-scan` (the default), every executed image is opened through `/proc/<pid>/exe` as soon as the exec event arrives. It is then hashed (MD5, SHA-1, SHA-256) and inspected by a worker pool. Results are cached per (device, inode, size, mtime, ctime). Scripts are scanned as well, whether they are started directly or given to an interpreter (`python3 tool.py`). A scan produces these alerts:

Before any I/O, the image path is classified (`internal/pathclass`) so images on pseudo-filesystems — `/proc`, `/sys` and `/dev` device nodes — are skipped without being opened or hashed; world-writable drop zones (`/tmp`, `/var/tmp`, `/dev/shm`) are always scanned, and a deleted or memory-backed image is never skipped. The coarse category (`SYSTEM`, `HOME`, `TMP`, …) is attached to each scan result.

| rule | |
|---|---|
| `INTEL_FILE_HASH` | the file's hash is a threat-intel indicator |
| `YARA_MATCH` | YARA rules matched; the rule's `severity` meta sets the alert severity |
| `BINARY_MODIFIED` | a file owned by a package differs from the package database (trojanised system binary) |
| `UNPACKAGED_SYSTEM_BINARY` | an executable in `/usr/bin`, `/usr/lib`, … that no package owns |
| `MEMORY_MATCH` | code in the memory of a process, not from a file, matches a YARA rule or ClamAV signature |
| `PACKED_EXECUTABLE` | UPX-packed or section-stripped ELF |
| `PADDED_EXECUTABLE` | an ELF file blown up with at least 1 MiB of filling |
| `EMBEDDED_PAYLOAD` | an ELF file with other data behind the program |
| `PROCESS_IMAGE_DELETED` | (startup sweep) a process runs from a deleted or memfd image |
| `UNSIGNED_KERNEL_MODULE` | `finit_module` of a module without an appended signature |

`rules/yara/tools.yar` recognises 115 known attack tools (password crackers, tunnels, scanners, remote-control frameworks, rootkits, …) by what is inside them: browser identifications, messages, magic numbers, XOR-hidden strings, Go package names. They still match when the file was renamed, where the rules in `rules/attack` that look at names do not. Many of these tools have honest uses, so expect alerts in a security lab. A tool that was packed, encrypted or had its strings changed is not recognised.

`rules/yara/linux_threats.yar` ships generic rules (miners, Mirai, LD_PRELOAD and LKM rootkits, reverse-shell scripts, PHP web shells, ransomware notes, backdoored sshd, known C2-framework artifacts (Meterpreter, Sliver, Mythic, Merlin, Havoc, …), ptrace/process_vm_writev injectors, and shell-profile backdoors), plus a couple of broad `PERCH_Generic_*` heuristics (generic C2/RAT strings, memfd fileless execution) kept separate at medium severity because they cast a wide net and can match benign network/container tooling — tune or exclude them with a glob like `YARA_MATCH:PERCH_Generic_*`. Any YARA rule set works, including ones written for LOKI/THOR: the externals `filename`, `filepath`, `extension`, `filetype` and `owner` are defined. Sources that fail to compile are skipped with a warning. YARA rules distributed in OTX pulses or MISP events are compiled in as well. Each matching rule raises its own alert whose rule id names the YARA rule — `YARA_MATCH:<rule_name>` (e.g. `YARA_MATCH:PERCH_XMRig_Miner`) — so the specific rule shows up directly in the CLI and GUI; an exclusion glob such as `YARA_MATCH*` still suppresses them all, while `YARA_MATCH:PERCH_XMRig_Miner` targets one.

`perch scan` runs the same checks on demand:

```sh
perch scan -yara rules/yara -intel iocs/ /tmp /var/www /home   # executables, scripts, libraries, modules
perch scan -yara rules/yara -procs                             # images of running processes
perch scan -all -json /srv/upload | jq 'select(.findings)'
```

## Written files

Some files do harm without ever being started as a program: a web server includes a page, cron reads a job. perch therefore also scans files when they are **written**, in two kinds of places:

- **Web folders** (`-web-paths`): every file, whatever its name, since a web shell can hide in `photo.jpg`. What is under these folders now also appears on the timeline when it is written.
- **Startup locations:** those of `PERSISTENCE_WRITE`, such as cron, systemd units and shell profiles, but not the lists of users and passwords.

A match raises the same `YARA_MATCH`, `CLAMAV_SIGNATURE_MATCH` or `INTEL_FILE_HASH` alert as for a program, and names the program that wrote the file.

- **When.** A file is scanned once it was left alone for 2 seconds (at most a minute after it was reported), and again after 30 seconds if it changed meanwhile. A folder that is moved into place is scanned with all that is in it.
- **Cost.** These scans have a queue of their own and run one after the other, so that they never delay the scan of a program that was started. Up to 50,000 files can wait; perch logs a warning if there are more.
- **What it does not see.** Files that were there before perch started (use `perch scan -all /var/www` for these), files over `-scan-max-size`, startup locations inside containers, folders that are moved into place inside a container, and what a program adds later to a file that it keeps open.
- **Turn it off.** Set `scan-written: false`.

## Incidents

An alert is a **signal**: it proves little by itself. An **incident** combines signals that belong together. The **Incidents** page of the console and `perch incidents` list them, with the signals in order, the programs that led to them and the ATT&CK tactics.

- **What belongs together.** Alerts of every kind (programs, files, network, DNS, malware, kernel, the computer itself) that have something in common. Each signal says what:

  | in common | for up to |
  |---|---|
  | **the chain of programs:** the same process, its parents or what it started, such as `php-fpm > sh > /tmp/x` | 4 hours |
  | **a container** | 4 hours |
  | **a file** that is not part of the system, by path or content | 24 hours |
  | **a server:** the same address, or a domain and its addresses (DNS servers do not count) | 24 hours |
  | **the moment:** alerts about no program, such as a hidden kernel module, a DNS tunnel or a new USB device, join the most severe incident of the same 5 minutes | 5 minutes |

  Parents that start unrelated programs do not count: systemd, cron, logins over SSH, the desktop, terminals and container engines. The first alert that connects two incidents makes them one.
- **When it is an incident.** With at least two different signals from separate moments, of which one is of severity medium or above. Several signatures that match one file are one signal, and so are several rules about one action. Signals that only share the moment do not count for this, nor for severity and title. But several alerts about the computer itself can make an incident of their own.
- **Excluded alerts** count as signals, since the harmless part of a chain can be what explains the rest. But they cannot make an incident without at least one alert that is not excluded.
- **Severity** is that of the worst signal that is not excluded, or high if the signals cover four or more ATT&CK tactics.
- **Closing.** Mark an incident as resolved or as a false alarm. What happens afterwards is another incident. If the same false alarm comes back, exclude its alerts.
- **Kept** for 90 days, in `<state-dir>/db/docs/incidents.json.gz`. The first start also searches the last 7 days of the timeline. A new incident is written to the log as well.
- **What it does not do.** Incidents trigger no [response](#active-response). Alerts about the state of perch itself, such as lost events, are left out.

## Network of devices

Several computers with perch can form a network. One is the **main device**, preferably one that is always on. The others send it their alerts, responses and incidents. The [plan](network-plan.md) says what else is to come.

```sh
sudo perch network create            # on the main device; it listens on TCP port 7118
sudo perch network invite            # prints a command with a code for one device
sudo perch network join perch1-…     # that command, on the other device
```

A running perch follows within seconds. The main device needs an open port 7118 in its firewall; the others need none.

- **In the console** of the main device, the **Devices** page (under System) lists all devices and when they were last heard of. The Timeline can show one device or all, and the Incidents page has those of every device. Exclusions are made, and incidents closed, on the device itself.
- **What stays on each device:** all events and the browsing history. An alert contains what led to it, such as the command line, and that is sent.
- **Joining.** The code works once and for 10 minutes. Whoever has it can join, so do not post it anywhere. It also contains the hash of the main device's key, so no other computer can pose as it. If the address in the code is wrong, name the right one with `invite -address`.
- **Connection.** TLS 1.3, where both sides accept only the key that they know. The main device talks to strangers only while a code is valid.
- **When a device was offline,** it sends what is missing later, as long as its own timeline still has it. A device that joins sends the last 7 days first.
- **Removing.** `perch network remove NAME` on the main device refuses the device from then on; what it sent is kept. `perch network leave` on a device ends its membership and deletes its key.
- **What a device sends is not trusted.** The main device checks and limits it, stores it apart from its own timeline, and does not act on it.
- **Limits.** "Not heard of" only shows on the Devices page and raises no alarm yet. Someone with root on a device can stop it from sending or make it send false alerts.
- **Files:** `<state-dir>/network/` has the key and the members, `<state-dir>/db/network/` the records of all devices (up to 1 GB, the oldest go first).

## Exposed applications

Once a minute perch looks which programs have bound a socket and wait for others at it, on the host and in containers. It works out what they are, from where they can be reached and where their files are. The **Exposed applications** page of the console (under Detection) lists them, the most exposed ones first; `perch apps` prints the same list without your answers.

| reachable from | sockets |
|---|---|
| **other computers** | TCP and UDP on all addresses or one of the network, and published ports of containers |
| **container network** | those in a container whose port is not published: this computer and other containers |
| **this computer** | TCP and UDP on a loopback address, such as 127.0.0.1 |
| **socket file** | Unix sockets that accept connections; `@` marks one without a file |

- **A firewall is not considered.** The list says what the programs allow, not what gets through.
- **Socket files.** Nearly every desktop program has one, so applications with nothing else are hidden until you choose "socket files only", search, or run `perch apps -files`.
- **UDP ports from 32768** are listed once they are open for a minute. Programs open such ports for a moment to ask something, and the kernel does not tell the two apart.
- **Published ports** of Docker are shown with the application in the container. Without Docker's `docker-proxy` (`userland-proxy: false`), and for rootless containers, this connection is not known.
- **Not listed:** sockets of the kernel itself, such as those of WireGuard and NFS, and raw sockets, which have no port (see `RAW_SOCKET`).
- **What it is for.** Files written to the folders of web applications are [scanned](#written-files), except in `node_modules`, `venv`, `.venv` and `.git`. And a program that is known to be a web application counts as a server: if it starts a shell, `SERVER_SPAWNED_SHELL` is raised, whatever the program is called.
- **To review.** perch asks where only you know the answer, and marks the page: whether a Python program is a web application, which folder it is in if that was not found or is too broad, whether to scan a folder of data, and whether a new port or folder is expected (after the first day). Until you answer, perch goes by its best guess for the scans, but raises no shell alerts on a guess.
- **Never watched as a whole:** `/`, home folders, `/opt`, system folders and the like. Name a folder in them instead.
- **Not asked about:** installed programs, those of a user that only this computer can reach, and those without a TCP or Unix socket, unless a definition says what they are. Use **Mark as web application** if one is.
- **Turn it off.** Set `applications: false`.

### Add an application

What perch knows about applications is in YAML files ([shipped ones](../internal/apps/definitions)). Put your own into `/var/lib/perch/applications/`, one or more to a file, separated by `---`. One with the `id` of a shipped definition takes its place. Try it with `sudo perch apps`, then restart perch.

```yaml
id: gitea
name: Gitea
kind: web                    # web: runs or serves what is in its folders
match:                       # service: does not. ask: perch asks you
  program: [gitea, 'gitea-*']  # file name of the program, with * and ?
  command: '\sweb(\s|$)'     # and/or a regular expression for the command line
folders:                     # every source that finds something counts
  - config: [/etc/gitea/app.ini]           # files, with * and ?
    find: '(?m)^\s*APP_DATA_PATH\s*=\s*(\S+)'   # the group (…) is the folder
  - arg: '--work-path[= ](\S+)'            # the same, for the command line
  - path: [/var/lib/gitea/custom]          # fixed folders
  - script: true                           # folder of the script it runs
  - working_dir: true                      # folder it was started in
  - program_dir: true                      # folder of the program, if nothing else was found
```

## Process memory

Malware can unpack itself in memory, or inject code into another program, so that no file ever shows it. perch therefore compares the YARA rules and ClamAV signatures with the memory of running programs as well: with executable memory that does not come from a file on disk, and, if a whole program was loaded there, with its data too. A match raises `MEMORY_MATCH:<signature>`, once for each process and signature.

- **When.** A program is checked 2 seconds after an alert of severity medium or above about it, or about someone who accessed its memory. All programs are checked at the start and every 10 minutes (`-memory-scan-interval`), one after the other and with breaks, so that this regular check takes about a tenth of one processor while it runs. Memory that did not change is not compared again.
- **What it does not see.** That memory is executable without a file is no alert by itself, since browsers, Java and Node do that all the time. Not found are payloads that no signature knows, payloads that are encrypted while perch looks, and changes to the code of a file that is already loaded. Of one process, up to 256 MiB are looked at.
- **Response.** A match counts like any other alert, see [Active response](#active-response).
- **Leave programs out.** Add an [exclusion](#exclusions-allowlist) of type `memory`.
- **Turn it off.** Set `memory-scan: false` in `/etc/perch/perch.yml` or in the Settings tab (File scanning), and restart perch. It is also off with `scan: false`.

## ClamAV signatures

perch uses ClamAV's signatures itself, without ClamAV and without a C dependency. Point `-clamav` (on `run` or `scan`) at databases: `.cvd`/`.cld` containers, or the files that are inside them. A match raises `CLAMAV_SIGNATURE_MATCH`, and its `match` detail says what matched:

| `match` | signatures | |
|---|---|---|
| `checksum` | `.hdb` (MD5), `.hsb` (SHA-1, SHA-256) | the file is identical to known malware |
| `content` | `.ndb` (body), `.ldb` (logical, also with regular expressions) | the file contains what is typical of this malware, so new variants match too; now and then a harmless file does as well |

Used are the signatures for ELF files, for text such as scripts (normalized like in ClamAV: lower case, single spaces), and for files of any type. False-positive lists (`.fp`, `.sfp`) and lists of withdrawn signatures (`.ign`, `.ign2`) are honoured. Not used are signatures for other types of files (Windows programs, documents, mail), for PE sections (`.mdb`, `.msb`), bytecode, and a few with features perch does not support: icons, image hashes, macros, look-around in regular expressions, and comparing numbers written as text. perch does not unpack archives or packed programs. `perch clamav stats` counts all of these. A file is compared for at most 30 seconds.

With the databases of December 2026, perch uses 542,000 checksums and 41,000 content signatures; 373,000 signatures are not used, nearly all of them for Windows programs. Loading them takes about 7 seconds and 200 MB of memory, and twice that for a moment during an update.

`perch clamav update` downloads and refreshes the official databases from the ClamAV CDN (the same `main.cvd`/`daily.cvd` freshclam uses) into `<state-dir>/clamav`, skipping any the mirror reports unchanged. Each download is **cryptographically verified before it is installed** — perch recomputes the CVD body MD5 and checks the header's RSA signature against ClamAV's published public key (a pure-Go port of freshclam's `cli_versig`), so a poisoned mirror or a TLS-stripping attacker cannot swap in a forged database; a failed check rejects the download. Pass `-skip-verify` to disable it. Then point `-clamav` at that directory:

```sh
sudo ./bin/perch clamav update                          # fetch into /var/lib/perch/clamav
./bin/perch clamav stats                                # signature counts on disk
sudo ./bin/perch run -clamav /var/lib/perch/clamav # use them
./bin/perch scan -clamav main.cvd,daily.cvd /usr/bin    # or point at specific files
```

The CDN rejects requests with an unrecognised `User-Agent` (HTTP 403); the downloader sends a freshclam-compatible one by default (`-user-agent` to override).

**Automatic updates.** `perch run` looks for new versions of the databases in `<state-dir>/clamav` every 6 hours (`-clamav-update`, at least `1h`; `0` turns it off). It verifies them as above, refuses versions older than the present one, uses the new signatures without a restart, and checks the programs that are already running against them. Only databases that are already there are updated: the first download is several hundred MB, so it is left to you (`perch clamav update`, or `--clamav` when installing), and perch has to be restarted once after it. Databases elsewhere, such as those of freshclam in `/var/lib/clamav`, are never changed by perch, and are read again when perch restarts. While an update is loaded, both versions are in memory for a moment.

## Threat intelligence

| source | flag |
|---|---|
| AlienVault OTX: subscribed pulses, incremental sync, cached for offline restarts | `OTX_API_KEY=… perch …` or `-otx-key-file` |
| STIX 2.1 bundles (indicator patterns and SCOs), MISP event JSON, OTX pulse exports | `-intel FILE_OR_DIR` |
| plain text / CSV / hosts-file lists (every field that looks like an IP, CIDR, domain, URL or hash) | `-intel` or `-intel-url URL` |

Indicators are matched by `INTEL_NETWORK` (connections and UDP sends to an indicator IP or CIDR), `INTEL_CMDLINE` (URLs, hostnames and IPs in command lines; a domain indicator also matches its subdomains) and `INTEL_FILE_HASH`. Each alert names the pulse or report, the malware tags and the ATT&CK ids from the feed. `perch intel update` populates the cache, and `perch intel lookup 203.0.113.7 evil.example` queries it.

## Active response

Nothing is done unless you ask for it with `-respond`. perch then acts on processes that it judges malicious, whatever rules they set off.

**When a process is malicious.** A single alert proves little, so perch counts the alerts of each process within an hour. It acts when there are

- more than processes of this program usually have,
- more than 95% of all processes with alerts on this computer raised themselves,
- more than `-respond-min-alerts` (3),

and at least one of them has the severity `-respond-severity` (high) or above. What is usual is learned over `-respond-learn` (7 days); until then perch does not act. Alerts that are already on the timeline count, so with a week of history it can act at once. The baseline is kept over restarts, survives updates of programs (`/opt/app-1.2/x` and `/opt/app-1.3/x` are the same), and does not grow with processes that were judged malicious. Excluded alerts and those of severity info are not counted.

**What started it.** An alert counts for the process that raised it and for up to three generations of its parents, as long as these are shells, wrappers such as `sudo`, or one-liners such as `python3 -c`. So if nginx is made to start `bash`, which starts `sh`, which runs `cat /etc/shadow` and `curl`, the alerts of all of them add up for `bash`, even though each command is gone after a moment. perch then ends the topmost malicious one, `bash`, with everything that it started.

Counting ends at the program that started the first shell, here nginx. It is named in the record ("started by /usr/sbin/nginx") but not to blame, and keeps running. Only if that program is outside of the system directories (`/tmp/dropper`) and raised an alert of at least `-respond-severity` itself is it counted, and ended, too. What is usual for a shell is learned separately for each such origin: a busy terminal does not make the same normal below nginx.

Two things act at once, without counting: the blocklist below, and `-kill-on RULE,…`, for example `-kill-on REVERSE_SHELL,CLAMAV_SIGNATURE_MATCH` (`YARA_MATCH` means every YARA rule).

**Preview.** Where an action is off, perch records what it would have done as `would kill` or `would quarantine`, with the alerts that led to it. Look at these on the timeline (kind "would have acted", or `kind: preview`) before you turn `-respond` on, and make exclusions for what is harmless: open the record, or right-click it, and choose **Create exclusion from the alerts behind this…**. The form is then filled in with the rules of these alerts and what they have in common, such as the program. The same works for what perch really did. `-respond-preview=false` turns this off.

**What is done:**

- `kill`: SIGKILL to the process, sent through a pidfd after checking that it is still the same process, and to everything that it started, listed in the record. They are all stopped first, so that none can start another in the meantime. Programs that went to the background are included if they raised one of the alerts. `-kill-on` ends only the one process that raised the alert.
- `quarantine`: the file of the program is copied into `<state-dir>/quarantine/<id>/` (0700 directory, file mode 0400) with JSON metadata (original path, mode, owner, SHA-256, reason). The same happens to the files of programs that it started and that raised alerts. The original then loses all permissions, so that other hard links to it cannot be run either, and is removed. A script that matches a YARA rule or ClamAV signature is treated the same way. `perch quarantine list` shows what is there, `restore ID` puts a file back with its mode and owner, `delete ID` removes it for good. Nothing is deleted automatically. Quarantine does not end a running process, so use it together with `kill`.
- `block`: the inode goes into the kernel `blocked_inodes` map. The BPF LSM then denies its execution (`bprm_check_security`) and executable mappings (`mmap_file`). On kernels where `mmap_file` cannot be attached, all opens are denied instead.

**What is left alone** (recorded as `spare`, with the reason):

- Files that are exactly as their package delivered them. If a shell is malicious, its process is killed, but the genuine `/bin/bash` stays. A `/bin/bash` that was tampered with is taken away. Where perch cannot ask a package manager, files in system directories stay.
- systemd, D-Bus and the SSH server: without them the computer cannot be used or reached.

Never touched are perch itself, what started it (your terminal, if you run it by hand), pid 1, the first process of a container (as a parent) and `-respond-exclude` paths. The start of a login shell by the SSH server is not counted either, so that a login cannot be cut off for being a login. This does not cover commands run over SSH, or what is done in the shell.

- The **blocklist** (`perch block add -path /opt/x` or `-sha256 H`) is persistent. Path entries are enforced in the kernel at startup. Hash entries kill the process and block the inode wherever a matching file is executed.

Denials produce `ENFORCEMENT_DENIED` alerts.

## Self-protection and integrity

- `-protect` attaches BPF LSM hooks. Signals that would stop perch are denied unless they come from perch itself or pid 1, so stop it with `perch stop` or your service manager. ptrace and `/proc/<pid>/mem` access are denied, and so are write, unlink, rename and truncate of its binary, rules, YARA files and feeds.
- With or without `-protect`, rules report attempts: `SELF_SIGNAL`, `SELF_TRACE` (ptrace, `process_vm_readv`/`writev`), `BPF_OBJECT_TAMPERING` (`BPF_LINK_DETACH`, `BPF_PROG_DETACH`, `*_GET_FD_BY_ID` by other processes), and `SELF_FILE_TAMPERED`. The binary and rule files are also re-hashed every interval.
- `SENSOR_BLIND`: a canary exec with a random nonce runs every interval and must come back through the kernel pipeline. If two in a row are missed, telemetry is not arriving: the BPF programs were detached, the ring buffer was tampered with, or the host is badly overloaded. While perch still works through a burst of events, it allows ten misses.
- `SELF_PROTECTION_MAP_TAMPERED`: the enforcement inode maps (`protected_inodes`, `blocked_inodes`) are plain BPF hash maps, so a process with `CAP_BPF` can delete their entries with `bpftool` and silently disable blocking — detection alone would miss the deletion itself. Every interval perch re-applies its authoritative entries and reports how many had been removed; enforcement is restored in the same pass. (The signal/ptrace guard needs no such repair: `self_tgid` lives in a frozen `.rodata` map that the kernel refuses to let userspace rewrite.)
- `SENSOR_EVENTS_DROPPED`: each BPF object counts the events it could not deliver because its ring buffer was full. An attacker can try to bury activity under an event flood; if the counter grows between intervals, perch reports the gap so dropped telemetry is never silent. The count of lost events on the Performance page is a total since perch started, so it never goes down; the chart shows whether events are still being lost. The buffer holds 64 MiB, and a program start takes about 1.4 KiB of it.
- `SENSOR_PROGRAM_REMOVED`, `BPF_PROGRAM_LOADED` (new kprobe/tracing/LSM programs by others, the usual eBPF-rootkit vector), and `KPROBE_OR_FTRACE_HOOK_ADDED` (new entries in kprobes/list, kprobe_events, uprobe_events, enabled_functions).
- `KERNEL_TAINTED` (new taint bits, high severity for unsigned, out-of-tree or forced modules), `HIDDEN_KERNEL_MODULE` (live in `/sys/module` but unlinked from `/proc/modules`), `HIDDEN_PROCESS` (alive and reachable as `/proc/<pid>`, but missing from the `/proc` listing), and `LD_PRELOAD_ACTIVE`.

## Behavioural analytics (statistical baselines)

Signatures catch *known-bad*; behavioural analytics catch *unusual-for-this-host*. With `-behavior` (on by default) perch builds a per-executable statistical baseline from the live event stream — which child processes each program spawns, which destination ports it dials — and raises an alert when a program with a **mature** baseline does something it has never done:

- **`UNUSUAL_CHILD_PROCESS`** — e.g. a web server or database that suddenly spawns `bash` or `nc` (classic web-shell / living-off-the-land). `T1059`, `T1203`.
- **`UNUSUAL_OUTBOUND_CONNECTION`** — e.g. a daemon that only ever used `:443` connecting to `:4444`. `T1071`, `T1571`.

The model is deliberately simple and **explainable** — frequency/rarity counting with an online maturity gate, not an opaque classifier. Every anomaly names the baseline it broke (*"nginx spawned 'bash' — never seen in its baseline of 1240 prior child executions"*). A built-in **warm-up** means a program is only judged once its baseline is old and populated enough (`-behavior-min-obs`, default 30 observations, **and** `-behavior-min-age`, default 15m), so a fresh deployment does not alert on everything. High-cardinality parents (interactive shells) saturate a per-program value cap, which suppresses novelty there rather than generating noise. The baseline persists to `<state-dir>/behavior.json` (`-behavior-state`) and survives restarts, so learning is not lost.

Anomalies are ordinary alerts: they print, drive response if configured, land on the timeline, and honour exclusions.

## Restarts and reboots

Some detections need hours or days of history. perch saves what they noted to `<state-dir>/db/docs/detections.json.gz` every 5 minutes and when it stops, and continues from there after a restart or reboot. A crash or power failure loses at most the last 5 minutes of it.

- **Beacons:** the intervals before and after a restart count together. The time in between does not, so a beacon is still found on a computer that is switched off every night.
- **Thresholds of YAML rules:** counts continue if the window is at least a minute long. The window keeps running while perch is stopped. Counts start over if the threshold is edited, or after a reboot if they are grouped by process or cgroup ID.
- **DNS:** the addresses seen for each name (`DNS_FAST_FLUX`), and which DNS alerts were already raised.
- **Changes while perch was not running:** a USB device that was never seen before, a router with another address or network card, and new kernel taint flags, for example from a module that loads before perch. The first start only takes notes.

Baselines and the contacted hosts are kept as well, in files of their own. Detections about a running process, or about what happens within seconds (`PORT_SCAN`, `DISCOVERY_BURST`, `SUSTAINED_CPU_USE`, …), start over. Changes to perch's own files while it is stopped are not reported, since every update makes some.

## Containers

Containers share the host's kernel, so perch sees their commands, files and connections without an agent inside. It must run on the kernel that runs the containers: for Docker Desktop that is its VM, for a remote Docker host that machine.

- **Identity.** Every event carries the container's ID, taken from its cgroup or else from the runtime above it in the process tree. Name and image come from root's Docker or Podman socket, if there is one. Tested with Docker; Podman, containerd, CRI-O, LXC and nspawn are recognised by their usual cgroup names. A container started inside another container counts as the outer one.
- **Verified containers.** An ordinary user can imitate a container, so only one that root set up is *verified*. Rootless containers are not. perch asks the Docker or Podman of the user who runs one for its name and image, which the console shows and an exclusion can use if it names that user (see [exclusions](#exclusions-allowlist)). They are checked against their own packages and have their own baselines, like any container. Nothing else is relaxed for them, and rules do not see that name and image, because the user could make them up.
- **Severity.** Alerts about files (credentials, persistence) drop to LOW when the file belongs to the container itself. They keep their severity if the file is mounted from the host, or if that cannot be checked, for example when the whole container is already gone. Execution and malware alerts are never lowered.
- **Scans.** Images and scripts are read from the container's own file system. The package checks treat a container as a system of its own: `BINARY_MODIFIED` compares a program with the package database inside its container (dpkg, apk, or the SQLite form of the RPM database; containers with an older RPM format or without packages are not checked), and `UNPACKAGED_SYSTEM_BINARY` reports only programs added after the container was created, which perch can tell on overlayfs. A file of the host is compared with the host's packages wherever it runs, and other files mounted into a container are not checked. Whoever has root in a container can also change its package database, as on any system.
- **Baselines** are learned per image, for rootless containers also per user, and not at all if the image is unknown.
- **Response.** Kill and block apply to containers. Quarantine does not, and reports that it was refused. `-scan-exclude` and `-respond-exclude` prefixes are about the host.
- **Rules** can match `container_id`, `container_name` and `container_image`; without them a rule covers host and containers alike. File rules match the path a process uses, so a container reading the host's `/etc/shadow` as `/host/etc/shadow` is not caught by a rule on `/etc/shadow`.
- **Console.** The Timeline filters by host, containers or one container (`container=host|any|<id, name or image>` in the API).

## Exclusions (allowlist)

Not every detection is malicious on your hosts — a CI runner that execs from a temp dir, a health probe that reads a sensitive file. Exclusions let you silence those without disabling a whole rule (`-disable`) or widening the code-level allowlists.

An exclusion matches an alert when **every** criterion it sets matches (and within a criterion, any value matches). An exclusion with no criteria is rejected, so a blank entry can never silence everything. Matchable fields: `rules` (rule IDs, glob, case-insensitive), `comm`, `exe` (path, glob like `/opt/app/*`), `cmdline` (substring), `uid`, `parent`, `container`.

There are three types, chosen with `type` (`-type` on the command line, or the Type field in the web console):

| `type` | needs | effect |
|---|---|---|
| none | any criterion | silences alerts that match |
| `signature` | `signatures`: names of YARA rules or ClamAV signatures, glob, case-insensitive | silences matches of these signatures, in files and in memory. `comm`, `exe`, `container` and the others limit it to certain programs |
| `memory` | a program: `exe`, `comm`, `container`, ... | perch does not read the memory of these programs. Their files are still scanned, and other alerts about them are not affected |

```sh
# a signature that is wrong about your files, wherever it matches
sudo ./bin/perch exclude add -reason "false alarm" -signature PERCH_XMRig_Miner
# only for one program
sudo ./bin/perch exclude add -signature 'Unix.Trojan.*' -exe /opt/scanner/bin/scanner
# do not look into the memory of the JVM
sudo ./bin/perch exclude add -type memory -exe '/usr/lib/jvm/*'
```

If several ClamAV signatures match and one is excluded, another one is reported. For `memory`, prefer `exe` to `comm`, since any program can choose its `comm` and so hide from the scan. A match that was silenced is not reported later for the same running program if you remove the exclusion, unless its memory changes or perch restarts. `perch scan` does not use exclusions.

Manage them with the `exclude` subcommand (writes the YAML file) or edit the file by hand — a running monitor reloads it within ~10s:

```sh
# a CI runner's temp-exec is expected
sudo ./bin/perch exclude add -id ci -reason "CI runner" -rule EXEC_FROM_TMP -exe '/opt/ci/*'
# a health check that opens a sensitive path
sudo ./bin/perch exclude add -reason "health probe" -comm healthcheck -cmdline '--probe'
sudo ./bin/perch exclude list
sudo ./bin/perch exclude test -rule EXEC_FROM_TMP -exe /opt/ci/runner   # -> EXCLUDED by: CI runner
sudo ./bin/perch exclude remove ci
sudo ./bin/perch exclude remove 0            # by list index
```

Each exclusion ANDs its set matchers: `rules` **and** `comm` **and** `exe` **and** `cmdline` **and** `uid` **and** `parent` **and** `container` must all match for an alert to be suppressed (values within one field OR; an unset field is a wildcard). So an exclusion can be scoped to specific rule(s) *and* a specific path/comm/command line at once.

`parent` (`-parent` on the command line) is the process that started the one in the alert: its name (`make`), or its path if the value contains a slash (`/opt/ci/*`), with globs. Only the direct parent counts, not its parents, and if perch does not know the parent the alert is not excluded. A name can be chosen freely by any program, so prefer a path where it matters. For example, to accept `curl` only when `backup.sh` runs it:

```sh
sudo ./bin/perch exclude add -reason "nightly backup" -comm curl -parent backup.sh
```

`container` (`-container` on the command line) takes container IDs, names or images, with globs; `*` means any container. **An exclusion on `exe` or a parent path without it covers only the host**, because the same path is a different file in every container. For a container that a user runs without root, put the user's ID in front: `user=1000:ghcr.io/example/game`. It matches only containers of that user, who could give any container that image, so use it for users you trust.

The file (`-exclusions`, default `<state-dir>/exclusions.yml`) is plain YAML:

```yaml
exclusions:
  - id: ci
    reason: CI runner
    rules: [EXEC_FROM_TMP]
    exe: ["/opt/ci/*"]
  - reason: health probe
    comm: [healthcheck]
    cmdline: ["--probe"]
  - type: signature
    signatures: [PERCH_XMRig_Miner]
  - type: memory
    exe: ["/usr/lib/jvm/*"]
```

- A matched alert **does not drive active response** (it is not counted, and `-kill-on` ignores it) and is demoted to a one-line INFO marker rather than a full alert. Explicit `block`-list entries and `-respond-exclude` behave as before.
- Excluded alerts are **still recorded on the timeline** (marked `excluded` with the reason) so suppression is auditable and reversible. They are also printed to the console as a one-line **INFO** false-positive marker (naming the rule and the exclusion that matched); run with `-show-excluded` to print the full alert detail instead.

### Automatic exclusion suggestions

perch proposes exclusions for you — it never applies them on its own. When a non-malware rule keeps firing for the same program, the running monitor logs a one-time hint (`-suggest-exclusions`, on by default; threshold `-suggest-threshold`, default 25):

```
exclusion suggestion ... rule=EXEC_FROM_TMP exe=/opt/ci/runner count=25 hint="perch exclude add -rule EXEC_FROM_TMP -exe /opt/ci/runner"
```

A suggestion is limited to the parent processes that caused the alert that often themselves, up to three. If `make` started a program 500 times and `nginx` twice, it covers `make`, and the program still alerts when `nginx` starts it. A parent is given by its path, or by its name if it is a script and perch only knows the path of its interpreter. The suggestion covers any parent only if there are more of them, none of which stands out, or if perch does not know them; it says so then. Clearing or accepting a suggestion settles it for the parents it lists, so another parent can bring up a new one.

For a full report, `exclude suggest` mines the timeline file (so `-timeline` must be or have been enabled) and lists every `(rule, program)` pair that fired at least `-min` times, with the parent processes it keeps coming from, skipping anything already covered by the current exclusions:

```sh
sudo ./bin/perch exclude suggest -min 25            # review candidates
sudo ./bin/perch exclude suggest -min 25 -apply     # append them to the exclusions file
sudo ./bin/perch exclude suggest -min 25 -clear     # dismiss the listed suggestions so they stop appearing
sudo ./bin/perch exclude suggest -reset             # forget everything previously cleared
```

Suggestions are recomputed from the timeline each time, so a candidate you don't want would keep coming back. `-clear` records the listed suggestions in `<state-dir>/suggest-dismissed.json` and `exclude suggest` (and the GUI) filter them out from then on; `-reset` empties that file so they can be suggested again. The GUI mirrors this: each suggestion has a **Dismiss** button, plus **Dismiss all** and **Restore dismissed** actions in the section header.

In the GUI, clicking a suggestion fills in the exclusion form so you can adjust it first. Adding the exclusion settles the suggestion, even if you changed it to cover less; it is recorded under `suggestions:` in the exclusions file, so removing that exclusion brings the suggestion back. Changing the rule to another one leaves the suggestion open.

Tamper, self-protection, malware-identity (intel/YARA) and kernel-integrity signals are **never** suggested — silencing those is almost always wrong, so they must be excluded by hand if truly needed.

### Consolidating exclusions

Over time a path allowlist accumulates near-duplicates — one entry per Steam game, per plugin, per build output. `exclude bundle` finds groups of path (exe) exclusions that share a directory and proposes replacing each group with a single prefix exclusion:

```sh
sudo ./bin/perch exclude bundle -group-min 3          # review proposed consolidations
sudo ./bin/perch exclude bundle -group-min 3 -apply   # replace each group with one prefix
```

So a dozen `…/Steam/steamapps/common/<game>/…` entries collapse into one `…/Steam/steamapps/common/*`. The suggested prefix is the groups' longest common directory, but it can **never widen into a shared directory**: it always stops one segment past the deepest "broad" directory, so `/`, `/home/<user>`, `/home/<user>/.local`, `/home/<user>/.local/share`, `/usr/bin`, `/opt` and the like are off-limits as bundle targets, and two unrelated apps under `~/.local/share` are never merged. Only exclusions constrained purely by path (optionally with the same rule set) are bundled; one that also narrows by comm/cmdline/uid is left alone. The Exclusions tab of the web GUI shows the same proposals under **Consolidate**, each with a one-click **bundle** button.

## Timeline and web GUI

With `-timeline`, perch keeps a complete record of everything it observes — every raw event, every alert, and every response action — in a durable, searchable database. Add `-gui` to also serve a local web console to search and investigate it. **In GUI mode the terminal (stdout) carries perch's own application logs** (startup, warnings, status), and the live detection feed is kept off the terminal — it is recorded and shown in the console. Without `-gui`, the detection feed streams to stdout and application logs go to stderr, so the two can be piped apart.

```sh
# headless recording only (detections stream to stdout, logs to stderr):
sudo ./bin/perch run -rules rules -respond kill,quarantine,block -timeline

# record + serve the web console (stdout becomes the application log):
sudo ./bin/perch run -rules rules -respond kill,quarantine,block -gui
#  → timeline web GUI  url=https://127.0.0.1:7117
#  → timeline web GUI, by name  url=https://perch.local:7117
```

- **Durable, lossless, SQLite-backed, SQL-queryable.** Every record is written to an **embedded SQLite database** under `<state-dir>/db/timeline/` (mode `0600`, via `github.com/mattn/go-sqlite3`) with typed columns (seq, time, kind, type, severity, pid/ppid/uid, comm, summary, mitre, excluded) **and** the full original event/alert JSON under a `raw` column, so nothing is thrown away and everything is queryable with SQL. Events are saved in batches, within 200 ms or every 500, which takes about a fifteenth of the disk writes on a busy host; alerts and responses are saved at once, together with the events before them. If perch is killed or crashes, at most the events of the last 200 ms are lost (a normal stop or restart loses none). **Retention** evicts the oldest rows to keep the live database under `-timeline-keep-bytes` (and, optionally, older than `-timeline-max-age`); with `-timeline-archive` the evicted rows are folded into standalone **gzip-compressed archive mini-databases** under `archive/` (`seg-<from>-<to>.db.gz`) instead of being deleted — the same segmented-archive lifecycle the old gzip log provided, now as cold SQLite files you can open individually. The console always searches the whole live database; its **archives too** checkbox (and `GET /api/events?deep=1`) continues in the archives. The inventory snapshots (packages, images, hosts, vulnerabilities, browser visits) are mirrored into SQLite tables beside events, which the **SQL-powered Trends charts** query (see Trends, below). The legacy single-file NDJSON mode remains available via `-timeline-file`.
- **Compression.** In database mode (the default) the archive mini-databases are gzip-compressed — roughly an 8× saving on this very repetitive JSON — and the inventory doc snapshots are gzip too. In legacy single-file mode, pass `-timeline-compress` (or give `-timeline-file` a `.gz` name) to gzip the stream; a restart appends a new gzip member (multistream), and all readers (reload, `exclude suggest`, `report`) transparently decompress.
- **Nothing kept in memory.** The console reads the timeline, its counts and its charts from the database; perch itself holds only the number of records per kind, severity and type. An event is written as soon as it is processed. A text search reads every record (about a second per million), so the live refresh slows down while one is open. Events that `-timeline-archive` moved out of the database are searched with the **archives too** checkbox (`deep=1`). In the legacy `-timeline-file` mode the newest `-timeline-max` records are held in memory instead.
- **Web console** (`https://127.0.0.1:7117`) with twelve pages, a shared live-refresh toggle, and client-side filtering:
  - **Finding your way** — Timeline, Incidents and Exclusions are always in the bar; the other pages are in the menus **Activity** (Processes, Browsing, Trends), **Network** (Connections, Hosts, DNS), **Detection** (Signatures, Exposed applications, Dependencies) and **System** (Devices, Performance, Settings). A menu opens under the mouse; a click or the arrow keys keep it open. The address names the page (`#dns`), so reloading, bookmarks and the back button work. An orange number marks a page with a problem and says how many there are to look at: open incidents, signatures that could not be loaded, applications to review, critical vulnerabilities, lost events or a problem with the network of devices. Opening the page clears the number until there are more; that of Incidents stays until every incident is closed. The name of the browser tab starts with the total, such as `(3) perch`, also while you look at another tab. It reads `perch (signed out)` once the session has ended, as nothing is counted then.
  - **Everywhere** — click a column header to sort a table by it, and again to reverse it. The Timeline and DNS tables are sorted in the live database, so the order covers all matches, not only the page shown. Right-click a PID, program, path, address, name, container or rule to look for it in the Timeline, or select any text in a table and right-click it; Shift + right-click opens the browser's own menu.
  - **Timeline** — one search box in the style of Kibana (KQL). Plain words search the whole record including the raw JSON; `comm: curl and not dst_port: (80 or 443)`, `path: /etc/*`, `severity >= medium and time > now-1h` or `dst: 10.0.0.0/8` search by field. Every recorded field can be used, names and recent values are suggested while typing, and **?** explains the rest. Differences from Kibana: a field matches its whole value unless there is a `*` (long texts such as `cmdline` and `summary` match a part), capitals never matter, "and" may be left out, and `field: { … }` is not supported. The + and − next to a field, in the table under the mouse and in the details, add it as a **filter** below the box; click a filter to reverse it, turn it off or edit it, and × to remove it. There are also menus for kind, severity and container, and a **hide excluded** toggle to drop alerts an exclusion already suppressed. Commands (and alerts) that ran **inside a container** are marked with a badge — inferred from the process ancestry, by spotting a runtime supervisor (a containerd/docker shim, a `conmon`, `systemd-nspawn`, …) above the process in the tree — showing the runtime and, when the supervisor's argv reveals it, the container id. Click any row to see every field, the process ancestry (the alerting process and its parent chain, collapsed until you open it), and MITRE ATT&CK techniques linked out; the full raw JSON payload is tucked behind a **Show raw** toggle so the useful fields are not buried. Every alert explains **how to investigate** it: searches of the Timeline filled in from the alert, which open beside it, then steps for that rule with commands to copy (perch never runs them). The steps are in `internal/investigate/steps*.txt`; YARA rules and rules of your own get those of their ATT&CK technique. **Right-click an alert** (or use the button in its detail pane) to jump to the Exclusions tab with an add-form prefilled from that alert — rule id, comm, exe, cmdline, uid, parent process and, for an alert from a container, its image — ready to review and save. The container field also offers any tag of the image, or only that container by name or ID. The detail pane also has a **Copy JSON** button (copies the record to the clipboard); the summary chips above the table are **clickable** to pivot the filter by kind or severity; and **Export CSV** and **Export NDJSON** buttons download the current filtered view.
  - **Processes** — a live `htop`-style process tree read from `/proc` (pid, ppid, user, state, threads, RSS, CPU seconds, command); sorting replaces the tree, and a button brings it back. Processes that have fired detections are flagged with an alert count so you can pivot from "what's running" to "what tripped a rule".
  - **Connections** — a live `netstat`-style view of TCP/UDP sockets (v4 and v6) read from `/proc/net`, each mapped to its owning pid/comm via socket inodes, with protocol / state / listening-only filters. When both ends of a connection are visible (e.g. a loopback pair) the **peer** column names the process on the other end, so inter-socket communication is easy to trace.
  - **Hosts** — a registry of every remote host the box has contacted, aggregated from the live stream: remote IP **and the name it was looked up by**, learned from the lookups shown in the DNS tab and from DNS replies seen on the network (perch sends no requests of its own for this, so a host contacted without a visible lookup has no name) (flagged **foreign** when it is a routable public address, vs private / CGNAT / link-local / ULA), connection count, the set of ports and protocols, which local processes reached it, and first/last seen. Answers "what external hosts has this machine talked to, and who did it". Hide the names with `-resolve-hosts=false`. The registry is **persisted** to `<state-dir>/hosts.json` (every minute and on clean shutdown) and reloaded on start, so the history and the Trends top-hosts chart survive restarts.
  - **DNS** — every name a program looked up, with the program, record type, answer, server and response time, or one line per name with the programs that asked for it. Failed lookups can be shown alone. A question that a local service (systemd-resolved, dnsmasq, Docker) passes on is shown for the program that asked first; a checkbox also lists the copies. The list comes from the timeline database (event type `dns`).
  - **Trends** — time-bucketed charts (inline SVG, no external code) over a selectable window: activity (events / alerts / responses), the process-creation vs network-connection rate, the top remote hosts by connection count (labelled by hostname when resolved, IP otherwise; hover for both), and — when vulnerability scanning is enabled — known **vulnerabilities by severity** and a **vulnerabilities-over-time** line chart that steps through the recorded scan totals (by severity) across the selected window, carrying in the last scan before the window as a baseline. Below those, a cluster of **SQL-powered** bars (alerts by severity, top alert rules, busiest executables, activity by user, most vulnerable packages, packages by manager) drawn from read-only SQL (`POST /api/query`) over the embedded database — the live `events` table (typed columns + `raw`) plus the `packages`, `images`, `hosts`, `vulns` and `browser` snapshot tables; only `SELECT`/`WITH` is accepted, over a read-only connection, capped and time-limited.
  - **Dependencies** — a software inventory of the host: installed **system packages** (read straight from the package manager's own database — dpkg, apk and pacman with no shelling out; rpm via its CLI when present) and **container images** known to the local runtimes. Images are gathered from Docker and Podman over their unix-socket API — **including rootless and Docker-Desktop** daemons, found via `DOCKER_HOST`/`CONTAINER_HOST`, `XDG_RUNTIME_DIR`, every user's `/run/user/<uid>/` socket, each user's `~/.docker/` sockets and the endpoint of every configured docker **context** — from **containerd** directly via `ctr` (every namespace: `moby`, `k8s.io`, …, so Kubernetes nodes and the Docker containerd image store are covered), and from CRI runtimes via `crictl`. Shows each source's status and count, a searchable package table (manager / name / version / arch) and image table (runtime+namespace / image / tag / id / size / containers-using-it). Re-collected at most once every 30s (also with **Refresh**) and **persisted** to `<state-dir>/deps.json`, so the last inventory is shown immediately after a restart. Also available as `perch deps [-json]`. Each package and image row carries a **vulnerability badge**; **click a vulnerable row** to open a drill-down that lists exactly which CVEs affect that dependency and why — severity, the advisory id linked to its page, the installed vs first-fixed version, and the title. **Vulnerability scanning:** with `-vuln-scan` (monitor) the server periodically scans the discovered container images **and the host's own system packages by version** (the latter on by default; `-vuln-scan-host=false` to scan images only), recording each CVE (id, severity, package, installed and fixed versions). With `-vuln-compose-root DIR` the same background scan also covers docker-compose services under `DIR` — passively (build-context lockfiles + already-local referenced images), never building or pulling. The scan **persists alongside the inventory** and survives restarts.

  **The matcher is always [OSV](https://osv.dev).** perch keeps an **offline OSV database** in `<state-dir>/vulndb`, syncing it automatically on first use and when it goes stale (~weekly); the monitor matches installed packages against it with no network call on the scan path. Severity is derived from each advisory's CVSS vector (v3 and v4). Manage the database directly with `perch vulndb sync|info` (sync defaults to Debian/Ubuntu/Alpine; add `-ecosystems npm,PyPI,Go` for language advisories). What differs is only how a container image's components are **enumerated**:

  - **trivy (preferred for images, when present):** perch runs [trivy](https://github.com/aquasecurity/trivy) (`-trivy-path` to locate it) purely as an **SBOM producer** — `trivy image --format cyclonedx`, with its own vulnerability database never consulted — and feeds the components (OS packages *and* in-image language dependencies: npm/PyPI/Go/…) to the OSV matcher. By default trivy is pointed at the host's **local image stores only** (`--image-src docker,containerd,podman`) and never pulls; pass `-pull` (CLI) / `-vuln-allow-pull` (monitor) to allow a registry pull for an image missing locally. This covers every runtime trivy can read, including containerd/CRI.
  - **pure-Go fallback (no external tool):** when trivy is absent — or `-native` (CLI) / `-vuln-native` (monitor) forces it — perch extracts each **local Docker/Podman image's** OS packages in pure Go over the container socket (it creates a container from the image without starting it, copies the package database and `os-release` out, and deletes it), then matches them against the same OSV index. Narrower than trivy (OS packages of docker/podman images only; distroless/scratch report cleanly as having none), but needs no external binary.

  **Host packages are always read in pure Go** (dpkg/rpm/apk) and matched by OSV; trivy is only ever used for images. CLI: `perch deps -vuln [-vuln-host] [-native]`; language lockfiles: `perch deps -lockfiles DIR`.

  The Dependencies tab shows a severity summary, a per-package and per-image vulnerability badge (click a vulnerable row for the per-CVE drill-down described above), a filterable findings table, and a **Scan vulnerabilities** button that triggers a fresh scan (`POST /api/vulns`); the **Trends** tab charts findings by severity and over time. The last scan's findings are **persisted** (alongside the inventory) and a time series of each scan's totals is kept in `<state-dir>/db/docs/vulnhist.json.gz` (`GET /api/vulns/history`), so both survive restarts. Scanning is best-effort: if the OSV index is missing the inventory is unaffected and the scanner reports itself unavailable with guidance to run `perch vulndb sync`.
  - **Browsing** — the web addresses the machine's users have visited, read from the browsers' **own history databases** (the Chromium family — Chrome, Chromium, Edge, Brave, Vivaldi, Opera — and Firefox, including their Snap/Flatpak locations). perch ships a tiny **read-only, pure-Go SQLite reader** (no cgo, no dependency) that walks each `History`/`places.sqlite` table, following overflow pages for long URLs and overlaying the **write-ahead log** so history reads correctly even while the browser is running. It is forensic, not interceptive — it does not sniff traffic or break TLS; it reads what the browser already recorded, so it sees full URLs, page titles, visit counts and timestamps, attributed to each user, browser and profile. The tab lists visited URLs (filterable by user, browser and text) or rolls them up **by domain**, **paged** (50/100/250/500 per page, or all) with first/prev/next/last controls; **Refresh history** forces a fresh read. Browsing history is sensitive personal data, so this is **off by default**: enable it with `-browser` (monitor) and the snapshot persists `0600` to `<state-dir>/browser.json`. Also available as `perch browser [-domains] [-user U] [-since DUR] [-json]`.
  - **Signatures** — whether your detection signatures are loaded and healthy. One card each for YARA, Sigma, perch's own YAML rules and ClamAV gives its state: **active**; **warning** (rules that failed to compile or use fields perch cannot evaluate, source files changed on disk since loading, a ClamAV `daily` database more than 7 days old, or a failed threat-intel refresh); **inactive** (nothing loaded, or `-scan=false` for YARA/ClamAV); or **off**. Below is a searchable table of loaded rules with severity, techniques, source file, hit count and last hit; click a row for details, or its hit count to open those alerts on the Timeline. Rules that did not load are listed with the reason, separating real gaps from rules skipped by design (another OS, a log source perch does not collect, deprecated, or below `-sigma-min-severity`). ClamAV shows its database files and recent hits instead of individual signatures. The tab describes what the **running** monitor loaded, so changed files need a restart to take effect, and hit counts cover the live timeline only, not archives. Read-only.
  - **Performance** — what perch itself costs: CPU, memory, events per second, queues, lost events and database size, with charts of the last hour, then every eBPF program with its share of CPU, runs per second and average run time, and every eBPF map with its memory. The time of eBPF programs is not part of the CPU of perch, because the kernel runs them inside whichever process triggers them. The kernel only times them on request (Linux 5.8 or later), which makes each run slightly slower, so perch asks for it only while this tab is open and stops about 20 seconds after. The history is kept in memory and starts again with perch.
  - **One exclusion for several alerts** — tick alerts on the Timeline (Shift for a range, Ctrl+click on a row; the selection survives a new search), then **Add one exclusion for all**. The form gets all their rules and what the alerts have in common: the same program, or the folder the programs share (never a broad one such as `/usr/bin`), the arguments they share, users, parent process and containers. Fields in which they differ are named and left open, or list the values where the exclusion would otherwise not say which program it is for.
  - **Exclusions** — manage the allowlist from the browser: see the current entries, add one with a form, **click an entry to load it into the form and update it in place** (the button switches to **Update exclusion**; **Cancel** returns to add mode), remove one with a click, add (or **Dismiss**) with one click the auto-suggestions mined from the timeline, and one-click-**consolidate** groups of path exclusions that share a directory (consolidating removes the superseded entries automatically). It reads and writes the same YAML file as the CLI; because the server runs in the monitor process, a change made here reloads **immediately**. This is the one write-capable part of the GUI; see the hardening note below.
- **Sign-in.** Only the user who started perch can sign in, with their system password. If you ran `sudo perch`, that is you, not root (`pkexec`, `doas` and `su` after a login work too). A system service was started by root, so name your account with `-gui-user`; root often has no password. No other account is accepted, not even root or another administrator. perch checks the password through PAM and stores no passwords. It uses the first PAM service that exists of `perch`, `password-auth`, `sudo`, `system-auth`, `other`; create `/etc/pam.d/perch` to set your own policy. A stack that needs more than one password prompt (e.g. a one-time code) cannot be used. Sessions end after 30 minutes idle, 12 hours, sign-out, a perch restart, or within a minute of the account being removed; a page with **live** on counts as activity, but the refreshes of the Performance page and the dots in the menus do not. Five failures pause sign-in for 30 seconds; attempts with other accounts are counted apart. Sign-ins are recorded as `CONSOLE_LOGIN` and `CONSOLE_LOGIN_FAILED`.
  Scripts sign in with `POST /api/login` (`{"username","password"}`, header `X-Perch: 1`) and send the returned token as `X-Perch-Session`. Everything needs it, `/metrics` included, except the page itself and `/healthz`, which then only says `ok`.
- **Deleted files.** Records of a program whose file was not on disk any more have the mark **deleted** next to the name, and so have those about a library that is gone and those of files that perch moved to quarantine. Click the mark, or search for `deleted: true`, to see only these. The names and paths themselves stay as they are. Malware often deletes itself, but programs that were updated while they ran show up too. In JSON it is `"deleted": true`, also for each process in `ancestry_info`. Records from earlier versions have `(deleted)` in the path instead.
- **HTTPS.** perch makes a key and certificate for the console when it first starts, for `perch.local` (`-gui-name`), `localhost` and `127.0.0.1`. Both are in `<state-dir>/tls/console.pem`, which only root can read. Every installation has its own, so nobody else ever holds the key. They are valid for five years and replaced by the first start in the last 90 days, or when the name changes. `http://` addresses are redirected to `https://`, and passwords are not accepted there.
- **Trust.** perch adds the certificate, without the key, to the trust store of the operating system (`perch-web-console.crt`, in `/usr/local/share/ca-certificates` on Debian and Ubuntu), so that curl and most programs accept it. It is not a certificate authority: even a thief of the key could not use it for another site. On Fedora and Arch the system may leave it out of the lists for programs for that reason.

  **Browsers on Linux have their own lists** and warn until you add it there once. Close the browser first. `certutil` is in the package `libnss3-tools` (Debian, Ubuntu) or `nss-tools` (Fedora):

  ```sh
  CERT=/usr/local/share/ca-certificates/perch-web-console.crt
  # Chrome, Chromium, Edge, Brave (the folder is ~/.local/share/pki/nssdb on some computers)
  certutil -d sql:$HOME/.pki/nssdb -A -n perch -t P,, -i $CERT
  # Firefox
  for p in ~/.mozilla/firefox/*/cert9.db; do certutil -d sql:$(dirname "$p") -A -n perch -t C,, -i $CERT; done
  ```
- **Remembered choices.** Filters, searches, table orders, live refresh and whether the suggestions for exclusions are folded are kept in the browser (its local storage) for the next visit, also after signing out. They belong to one address: `perch.local` and `127.0.0.1` remember separately. **Reset filters** resets those of the Timeline.
- **Name.** On this computer the console is also at `https://perch.local:7117`. When it starts the console, perch adds one marked line to `/etc/hosts` for this; other computers do not learn the name. Choose another with `-gui-name`, or `-gui-name ''` for none, which removes the line. A name that already leads elsewhere in that file is left alone, and perch logs a warning. The line stays when perch stops. To leave out the port, set `-timeline-addr 127.0.0.1:443` if nothing else uses it.
- **JSON API** behind the GUI: `GET /api/events?q=&kind=&min_severity=&type=&pid=&since=&until=&limit=&offset=&deep=&excluded=` (records newest-first; `deep=1` also searches the archives; `excluded=0` leaves out alerts that an exclusion matched; `matched` stops counting at 10,000 and `more` is then true), `GET /api/stats` (counts by kind/severity/type), `GET /api/processes` (process snapshot + per-pid alert counts), `GET /api/connections` (socket snapshot with pid/comm), `GET/POST /api/exclusions` (list / add), `POST /api/exclusions/delete`, `GET /api/suggestions` (proposed exclusions) + `POST /api/suggestions/dismiss` (clear one / all / reset), `POST /api/exclusions/common` (propose one exclusion for several alerts; changes nothing), `GET /api/exclusions/bundles` + `POST /api/exclusions/bundle` (propose / apply path consolidations), `GET /api/hosts` (foreign-host registry), `GET /api/signatures` (loaded signatures, their health and hit counts), `GET /api/attention` (counts behind the dots in the menus), `GET /api/perf` (what perch and its eBPF programs cost), `GET /api/series?window=&buckets=` (time-bucketed trends), `GET /api/deps` (system-package + container-image inventory, cached ~30s, with a compact vulnerability summary when scanning is on), `GET /api/vulns` (full vulnerability scan report) + `POST /api/vulns` (trigger a fresh scan), `GET /api/browser` (visited-URL history with a by-domain rollup, when `-browser` is set) + `POST /api/browser` (force a fresh read).
- **Operational endpoints.** Alongside the GUI the server exposes `GET /healthz` (JSON liveness: status, version, uptime, record count), `GET /metrics` (Prometheus text — records held, counts by kind, alerts by severity, uptime), and `GET /api/export?format=csv|ndjson` (the current filter's records as a file download). All three are loopback-only like the rest.
- **Exposure.** The GUI is read-only except for exclusions, clearing suggestions, and (only when signed in) settings and restart. Reads are `GET`/`HEAD`; every write is a `POST` that must carry a custom `X-Perch` header and, if an `Origin` is present, be same-origin — a cross-site page cannot set a custom header on a "simple" request without a CORS preflight the server never grants, so this blocks CSRF and DNS-rebinding writes. Every request (reads included) must also carry a loopback `Host` (`127.0.0.1`/`localhost`/`[::1]`) or the console's own name (`-gui-name`, once it is in `/etc/hosts`); a request whose `Host` is an attacker domain is refused, which defeats DNS-rebinding **reads** of the telemetry. The server sets `nosniff`/CSP (with `frame-ancestors 'none'`)/`X-Frame-Options: DENY`/`no-referrer` headers and renders untrusted strings with `textContent` so a crafted process name cannot run script in the browser, and neutralizes spreadsheet-formula injection in the CSV export. It requires a sign-in (see above) but speaks plain HTTP, carries sensitive host telemetry and edits the allowlist, so it is meant for a loopback bind. Binding `-timeline-addr` to a non-loopback address logs a warning — use SSH port-forwarding or a TLS reverse proxy instead. Use `-timeline-addr ''` to record to disk without a GUI.

## Custom detections in YAML

Write rules as YAML files and load them with `-rules`. The full reference is in **[RULES.md](../RULES.md)**.

```yaml
id: CRON_SPAWNS_DOWNLOADER
severity: high
mitre: [T1053.003, T1105]
event: exec
detection:
  scheduler:
    ancestors.name: [cron, crond, atd]
  downloader:
    name: [curl, wget]
  condition: scheduler and downloader
message: "{name} launched from a scheduled task: {cmdline}"
```

```sh
perch -rules rules/ -validate     # check rules (no root)
sudo perch -rules rules/
```

`rules/` ships 26 general rules across process, network, syscall and file events, and the [ATT&CK rule pack](#attck-rule-pack). [rules/README.md](../rules/README.md) explains how to use, tune and add rules. Rules can declare the extra syscalls and file paths they need, and perch adds those to the kernel-side watch lists at startup.

## Built-in detections

| ID | Sev | What | MITRE |
|---|---|---|---|
| `REVERSE_SHELL` | CRIT | shell/interpreter whose stdin **and** stdout are inet sockets (resolved via `/proc/<pid>/fd` + `/proc/<pid>/net/*`) | T1059.004 |
| `SHELL_NETWORK` | HIGH | shell opens an outbound TCP connection (bash `/dev/tcp`), or a process connects out then execs an interactive shell in the same pid | T1059.004 |
| `SERVER_SPAWNED_SHELL` | HIGH | nginx/apache/php-fpm/java/postgres/… spawns a shell or netcat (web shell) | T1505.003 |
| `EXPOSED_APP_SHELL` | HIGH/MED | a shell anywhere below a program with an open TCP or UDP port, see [below](#shells-below-an-open-port) (MED if only this computer can reach the port and it is no known web application) | T1190, T1059.004 |
| `SUSPICIOUS_CMDLINE` | var | ~25 regexes: `nc -e`, `/dev/tcp`, `curl \| sh`, base64 → sh, `pty.spawn`, history/log wiping, firewall off, miners, `LD_PRELOAD=/tmp`, … | T1059 |
| `EXEC_FROM_TMP` | MED/HIGH | exec from `/tmp`, `/var/tmp`, `/dev/shm` (HIGH for shm or hidden names) | T1036.005 |
| `FILELESS_EXEC` | CRIT | exec via `/proc/self/fd/N`, `/dev/fd/N`, a memfd image or a deleted file | T1620 |
| `PRIVESC_EXEC` | HIGH/CRIT | non-root user runs an image with euid 0 that is not an expected setuid tool | T1548.001 |
| `PRIVESC_KERNEL` | CRIT | process with uid/euid/suid all non-zero later has euid 0 **without exec**, which only a kernel exploit can do | T1068 |
| `SETUID_ROOT_ATTEMPT` | MED | non-root process calls `set*uid/set*gid(0)` | T1548 |
| `PTRACE_INJECTION` | HIGH | `PTRACE_ATTACH/SEIZE/POKE*/SETREGS` (LOW for debuggers, CRIT against sshd/sudo/agents) | T1055.008 |
| `KERNEL_MODULE` | HIGH | `init_module`/`finit_module`/`delete_module` | T1547.006 |
| `BPF_PROG_LOAD` | MED | eBPF program loaded by an unexpected process, with the program's name and type | T1014 |
| `PROCESS_MEMORY_ACCESS` | HIGH | full access to another process by other means than `ptrace`, such as `/proc/PID/mem` or `pidfd_getfd` (LOW for debuggers and a parent's own child) | T1055.009, T1003.007 |
| `RAW_DEVICE_ACCESS` | HIGH | a disk, `/dev/mem`, `/dev/kmem` or `/dev/port` opened by something other than a disk tool, whatever the device node is called | T1006, T1561 |
| `RAW_SOCKET` | MED | packet or raw socket opened by an unexpected process (sniffing, forged packets) | T1040 |
| `CONTAINER_SOCKET_ACCESS` | MED/HIGH | connection to the Docker, containerd, CRI-O or Podman socket by something other than their clients (HIGH for any program inside a container) | T1610, T1611 |
| `USERNS_CREATE` | MED | any process creates a user namespace, where it has all capabilities: a common first step of kernel exploits and container escapes. Expect false positives from browsers, sandboxes and container tools; tune them out with [exclusions](#exclusions-allowlist) | T1068, T1611 |
| `CREDENTIAL_ACCESS` | HIGH | open of `/etc/shadow`, `gshadow`, SSH host keys or `~/.ssh/id_*` by unexpected processes | T1003.008 |
| `PERSISTENCE_WRITE` | HIGH | write-open of cron, systemd units, `ld.so.preload` (CRIT), sudoers, PAM, shell rc files, `authorized_keys`, … | T1053, T1543, T1098.004, T1574.006 |
| `SUSPICIOUS_LISTENER` | var | shell (CRIT), netcat/socat (HIGH) or ad-hoc `http.server` (LOW) listening | T1571 |
| `SUSPICIOUS_PORT` | MED | connect to 4444, 1337, 31337, IRC, Tor or stratum ports | T1571 |
| `PORT_SCAN` | MED | ≥ 40 distinct destinations from one process in 10s | T1046 |
| `BEACONING` | LOW–MED | 8 connections to the same public address at nearly even intervals (5 s to 6 h), [also across reboots](#restarts-and-reboots) | T1071, T1029 |
| `RENAMED_UTILITY` | HIGH | a copy of an installed tool (shell, curl, …) runs under another name | T1036.003 |
| `DNS_GENERATED_DOMAINS`, `DNS_FAST_FLUX`, `DNS_TUNNEL` | | many random names that do not exist, one name with ever-changing addresses, many long names below one domain. Raised for the program that asked; PID 0 if that was no process of this host, such as a virtual machine | T1568, T1071.004 |
| `USB_DEVICE_CONNECTED`, `GATEWAY_MAC_CHANGED`, `DEFAULT_GATEWAY_CHANGED`, `SYN_FLOOD`, `LARGE_UPLOAD` | | checks of the whole host (`internal/hostwatch`); shown with PID 0 | T1200, T1557, T1499, T1048 |
| `PROCESS_CHANGED_NAME`, `LIBRARY_FROM_TEMP`, `SUSTAINED_CPU_USE` | | checks of all running processes, once a minute | T1036, T1574, T1496 |
| `DISCOVERY_BURST` | MED | ≥ 6 distinct recon tools (`whoami`, `id`, `uname`, `ps`, `ss`, …) under one parent within 30s | T1082 |
| `SYSCALL_FLOOD` | LOW/MED | per-process syscall rate above `-syscall-rate`, polled from a BPF map | T1499 |

Sample output:

```
13:44:38.284 [CRITICAL] REVERSE_SHELL sh started with stdin/stdout connected to 127.0.0.1:35911
    pid=11545 ppid=11544 uid=1000 euid=1000 comm="sh" mitre=T1059.004,T1071
    cmd: sh -i
    tree: sh(11545) <- python3(11544) <- bash(11462) <- sshd(402)
```

### Testing the detections

`scripts/simulate.sh` triggers each rule harmlessly. Everything stays on loopback, and temp files are removed when it exits. Run perch as root in one terminal, then run the script as a normal user in another:

```sh
./scripts/simulate.sh                 # all default simulations
./scripts/simulate.sh revshell flood  # specific ones
./scripts/simulate.sh privesc         # needs sudo (creates a temporary setuid binary)
./scripts/simulate.sh shellnet        # TCP connect to your DNS server's port 53
./scripts/simulate.sh yaml            # triggers for the example YAML rules (run with -rules rules)
./scripts/simulate.sh attack          # triggers for the ATT&CK pack (run with -rules rules)
./scripts/simulate.sh webfile         # a web shell written to a web folder (pass -web-paths /tmp/perch-web)
./scripts/simulate.sh yara            # YARA_MATCH (default build; pass -yara rules/yara)
```

Unit tests for the rule logic and event decoding (no root needed): `go test ./...`. Benchmarks for the hot path: `go test -run ^$ -bench . ./internal/probe ./internal/rules`.

### Shells below an open port

`EXPOSED_APP_SHELL` asks one question of every shell that starts: is there a program with an open port among its parents, however far up? If so, the alert names the program, its ports and the whole chain, for example `server > worker > python3 > bash`.

- **How ports are known.** A TCP port counts from the moment it is opened. UDP ports, and TCP ports opened in unusual ways, are found when perch starts and then once a minute (with `applications: true`). UDP ports from 32768 and Unix sockets do not count.
- **Broken chains.** If a process in between ends, so that the shell gets another parent, it is still traced back to the program. The missing part is shown as `…`.
- **Severity.** High if other computers can reach a port (a firewall is not considered), or if you marked the program as a web application. Otherwise medium.
- **No alert** for shells below programs that are there to start them (sshd, systemd, cron, container engines, supervisord, terminals, tmux), if they are installed in a system folder; for a shell that another shell starts, as the first one was reported; and where `SERVER_SPAWNED_SHELL` was raised already.
- **Expect some noise** from development servers, editors, game launchers and build servers, which start shells on purpose. Exclude the rule for the direct parent of the shell, or for its command line.

## Layout

```
bpf/perch.bpf.c      eBPF programs (CO-RE)
bpf/perch.h          event structs shared with Go (bpf2go generates the Go types)
bpf/vmlinux.h             generated from kernel BTF (`make vmlinux`)
internal/probe            load/attach, ring buffer reader, decoding, map polling
internal/event            Go event types
internal/localauth        sign-in to the web console for the user who started perch, through PAM (libpam loaded at run time)
internal/proc             process table (ancestry, per-process correlation state, PID-reuse-safe)
internal/container        which container a process runs in (cgroup, then ancestry; names from the engine), and files as it sees them
internal/detect           engine (YAML and Sigma rules on several goroutines, alerts in event order), built-in Go rules, syscall-rate monitor
internal/rules            YAML rule loader, matcher, condition parser, thresholds, Sigma import
internal/mitre            ATT&CK Linux technique catalog, coverage report, Navigator layers
internal/intel            IoC store, STIX/MISP/OTX/text parsers, OTX client, feed manager, intel rules
internal/dnsnames         DNS: joins questions and answers of programs into events, notices suspicious lookups, and learns the host names of remote addresses (for `dst_host` / Sigma `DestinationHostname`)
internal/hostwatch        host-wide checks without an event: USB devices, gateway, process names, CPU use, SYN floods, uploads
internal/scan             image scanner: hashes, YARA (build tag yara), ClamAV hash sigs, dpkg/rpm verification, ELF checks
internal/clamav           ClamAV signatures in pure Go: loader, matcher and downloader
internal/pathclass        allocation-free path classifier (SYSTEM/HOME/TMP/… + pseudo-fs scan skip)
internal/response         kill, quarantine, blocklist
internal/exclude          operator exclusions (allowlist): YAML store + matcher
internal/behavior         behavioural analytics: per-executable statistical baselines + anomaly rules
internal/state            what detections remember across restarts and reboots
internal/sigstatus        what signatures the running monitor loaded, their health, and source-file drift (GUI Signatures tab)
internal/config           the configuration file (YAML, edited in place)
internal/suggest          automatic exclusion suggestions (offline timeline analysis + live tracker)
internal/backlog          the queues in memory that absorb bursts of events and alerts
internal/integrity        self-protection rules, canary, BPF/kprobe/taint/module/process checks
internal/store            embedded SQLite storage engine (log.go, github.com/mattn/go-sqlite3, cgo): one live database of typed records + raw bytes, retention evicting old rows into gzip-compressed archive mini-databases, read-only SQL (QuerySQL) and atomic snapshot tables (ReplaceTable), plus a versioned gzip document store (docs.go)
internal/localname        the console's name in /etc/hosts (-gui-name)
internal/localcert        the console's certificate, and the trust store of the system (-gui-tls, -gui-trust)
internal/timeline         durable, SQLite-backed timeline on internal/store (full-history deep search across the live DB + archives) + in-memory index + trends series (incl. persisted vulnerability-count history) + read-only SQL endpoint (/api/query over events and inventory snapshot tables, powering the Trends charts) + local web GUI (one page per tab); legacy single-file NDJSON mode retained
internal/incident         combines alerts into incidents, by processes, files, containers, servers and time
internal/network          network of devices: keys, joining with a code, mutual TLS, sending and receiving alerts and incidents
internal/apps             applications that bind sockets, from where they can be reached, their folders and the answers about them; definitions/*.yml describe them
internal/deps             dependency inventory: system packages (dpkg/rpm/apk/pacman) + container images (docker/podman/containerd/cri); persisted gzip to db/docs/deps.json.gz; vulnerability scanning (vuln.go): OSV is always the matcher (osv.go, cvss.go/cvss4.go, osvver.go/langver.go), image components come from trivy's CycloneDX SBOM or the pure-Go container-socket reader (imagepkgs.go), language lockfiles via lockfiles.go, docker-compose discovery via compose.go (passive: no build/pull)
internal/browser          visited-URL history: reads browser history databases (Chromium family + Firefox) with a pure-Go read-only SQLite reader (sqlite.go, incl. WAL overlay + overflow pages); per-user/-browser/-profile; persisted gzip to db/docs/browser.json.gz
internal/sysmon           /proc snapshots for the process-tree and connections GUI tabs (+ inter-socket peer pairing)
internal/netmon           foreign-host registry: remote hosts contacted, aggregated by IP (+ names from observed DNS answers); persisted gzip to db/docs/hosts.json.gz across restarts
internal/perfmon          what perch costs: CPU, memory, events, and the time of its eBPF programs (GUI Performance tab)
internal/users            uid → user name cache
bpf/enforce.bpf.c         BPF LSM programs: exec/open/mmap blocking, self-protection
rules/                    example YAML rules; rules/attack: ATT&CK pack; rules/yara: YARA rules
sigma/                    example Sigma rules (load with -sigma sigma)
internal/output           text / JSON printer
internal/syscalls         x86_64 syscall name table
cmd/perch            CLI (run, scan, quarantine, block, intel, mitre, stop)
```

### Adding a rule

Write a YAML rule if you can ([RULES.md](../RULES.md)). Give it a `description` that a non-expert understands: the console shows it with every alert. For a Go rule, implement `detect.Rule` (`Meta()`) plus one or more of `ExecRule`, `NetRule`, `SyscallRule`, `FileRule`, `SecurityRule` or `AnyRule`, then add it to `DefaultRules()` in `internal/detect/rules.go` and describe it in `internal/detect/descriptions.go`. If a rule needs a syscall's arguments, add the syscall to `defaultWatch()` in `cmd/perch/run.go`. It is then sent to userspace as an `event.Syscall`.

## Design notes & limitations

- **Overhead.** Every syscall goes through `sys_enter` and `sys_exit`, but only map lookups and counter updates happen there. Every open also has its real path worked out in the kernel. Events go to userspace only for watched syscalls, which are rare by design, and for opens under sensitive prefixes. The prefix check is an LPM-trie lookup in the kernel. UDP sends are deduplicated per (pid, destination) for 5s in the kernel.
- **Containers.** When perch runs inside a non-init PID namespace, the BPF side translates every PID into that namespace so it matches `/proc`. Containers started below that namespace are included. Events from tasks outside it (host processes, kernel threads) are dropped. They can't be looked up in the monitor's `/proc`, and their global PIDs would collide with namespaced ones.
- **Attempts count.** `ptrace`, `setuid(0)`, `finit_module` and `/etc/shadow` opens are reported even when they fail with `EPERM`. That is intentional for detection. The alert's `syscall` line shows the call's number, arguments and return value, so you can tell an attempt from a success. Flags, commands, signals and modes are shown by name, and string arguments as text, up to 127 bytes each. A string that cannot be read is shown as its address. Passwords in `mount` options are replaced by `***`. Calls are captured in `sys_enter` and completed in `sys_exit`; one that has not returned after 250 ms is reported with "result unknown", so a call that hangs, or a rootkit that disables perch while it loads, is still reported.
- **Kernel module names.** The name of a module is known once the kernel accepts it. If it refuses the module, the alert names the file given to `finit_module`; `init_module` has no file, so the alert says "name unknown".
- **LSM hooks where they fit.** Files, `listen`, `bpf`, module files and all `security` events are observed with BPF LSM programs. At startup perch checks that the kernel really runs them, because a kernel booted without `bpf` in its LSM list accepts them and then never calls them. If it does not, or if one hook cannot be attached, perch uses fentry on the function that calls the LSMs, or a kprobe. The log line `perch running` gives the counts (`lsm_hooks`, `trace_hooks`). The rest stays on tracepoints and kprobes because the LSM hook knows less: `socket_connect` and `socket_sendmsg` run before the socket has a source port, `socket_accept` before the peer is known, there is none for a process exit, and none that names the file in `utimes`.
- **DNS.** Questions and answers are read as a program sends and receives them on port 53 (UDP and TCP, IPv4 and IPv6, in containers too). Lookups that the C library hands to a local service without DNS, as with `nss-resolve`, are seen at `getaddrinfo` in the host's C library; those entries have no server, and names from `/etc/hosts` appear among them. Not visible: encrypted DNS (over HTTPS, TLS or QUIC; `ENCRYPTED_DNS_SERVER_LOOKUP` and `ENCRYPTED_DNS_CONNECTION` report its use by anything but a browser), DNS on other ports, mDNS, and packets built on raw sockets. The same lookup by the same process is recorded once a minute; the next record says how many were left out.
- **What LSM hooks cannot see.** The kernel asks its security modules in turn and stops at the first refusal. An access that SELinux, AppArmor or Yama has already denied never reaches perch's LSM program, but it does reach the fentry hook: use `-lsm=false` if you want those attempts too. Attempts by plain absolute path and watched syscalls are reported in both modes. What perch itself blocks is reported as `ENFORCEMENT_DENIED`. `sudo scripts/security-events-test.sh [-lsm=false]` checks these events on your kernel.
- **Sensitive files are matched twice.** On entry to a syscall by the path the caller passed, which is how failed attempts are seen, and inside the kernel (`security_file_open`, `security_path_*`) by the file that was really reached. So relative paths, symlinks, `..`, `chroot`, bind mounts, `/proc/PID/root`, file handles, io_uring and 32-bit syscalls make no difference. `"resolved": true` marks a path that came from the kernel. A *failed* attempt is only seen if the caller passed the plain absolute path. This costs under 1 µs per open. Not seen: use of a file that was opened before perch started. Reading the raw disk gives `RAW_DEVICE_ACCESS`, but not which files were read. `sudo scripts/file-paths-test.sh` checks all of this on your kernel. Kernels without one of the hooks log a warning and fall back to the caller's path for that operation.
- **x86_64 only.** This covers the syscall table and the `pt_regs` argument access. Porting to arm64 means a different `-target`/`__TARGET_ARCH_arm64` and another syscall table.
- **Blocking is by inode.** A blocked file that is copied elsewhere is a new inode. Block by SHA-256 to catch copies; those are enforced when the copy is first executed (kill and then inode block). A blocked inode is only honoured while its size is unchanged, which guards against inode reuse.
- **Self-protection is not a root-proof boundary.** A root attacker can still unload BPF programs through other means, reboot, or use kernel exploits. Enforcement-map deletions with `bpftool` are detected and self-healed within one integrity interval (`SELF_PROTECTION_MAP_TAMPERED`), so there is a window of up to `-integrity-interval` before an entry is restored; shorten the interval if that matters. The goal is that tampering is denied where possible and always loud: canary, program inventory, map reseal, alerts.

- **Dead-man's-switch heartbeat (`-attest`).** Against a kernel-capable (ring-0) adversary that can eventually blind perch, on-box detection has a ceiling — so perch also emits a **forward-secure, hash-chained, authenticated heartbeat** of its state to an **out-of-band** sink (remote syslog over TLS, and/or an append-only store). Each beat is MAC'd with a one-time key that is immediately ratcheted (`kₙ₊₁ = H(kₙ)`) and wiped, so an attacker who compromises the host at time *n* **cannot forge or alter any earlier beat**; a monotonic counter and per-beat hash chaining make a dropped or spliced beat detectable. The alarm lives on the **verifier**, off the monitored host: silence past the interval, a sequence gap, or a bad MAC is itself the alert. The seed is shared with the verifier out of band at enrollment and is held only in memory on the monitored host (never written to its disk), because an attacker who read it could rewrite history. For hosts where the eBPF sensor does not run — notably **Raspberry Pi and other ARM boards** — the same engine ships as the dependency-free, pure-Go **`perch-beacon`** binary (`make beacon-pi` cross-builds arm64/armv7/armv6), attesting host liveness, monitored-file hashes and the kernel IMA log.
- **Text output is for a trusted console.** Process names, argv and filenames are attacker-controlled; in text mode they are escaped (control bytes, ANSI, CR/LF rendered as `\xNN`) so a crafted argv cannot forge or erase log lines on a terminal. Prefer `-json` when shipping to a log pipeline.
- **Allowlists** (setuid tools, credential readers, package managers, …) are maps at the top of `internal/detect/rules.go`. Tune them for your fleet.
