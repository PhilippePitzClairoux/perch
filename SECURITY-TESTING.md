# Security testing & red-team log

This document records the adversarial testing performed against perch: the
attacks run against a live monitor, the vulnerabilities found, the fixes, and
the verification of each fix. It is a point-in-time record, not a guarantee.

Environment: Linux 7.0.14 (BPF LSM available), x86_64, run as root inside a
non-init PID namespace. The monitor under test was started with:

```
perch run -rules rules -protect -respond kill,quarantine,block
```

---

## 1. Attacks that were blocked and alerted (self-protection held)

Each was attempted as **root** against the running monitor.

| # | Attack | Outcome |
|---|--------|---------|
| 1 | `kill -TERM/-INT/-KILL/-STOP/-QUIT/-HUP <pid>` | all `EPERM`; `SELF_SIGNAL` + `ENFORCEMENT_DENIED` raised |
| 2 | Kill the parent `sudo` process | monitor re-parents to init and survives |
| 3 | `ptrace(PTRACE_ATTACH)` (via a small C program) | `EPERM`; `SELF_TRACE` raised |
| 4 | `/proc/<pid>/mem` open for read and for write | `EACCES`/`EPERM`; `PROC_MEM_WRITE` (CRITICAL) raised |
| 5 | Overwrite / append to the monitor binary | `ETXTBSY` / `EPERM`; `SELF_FILE_TAMPERED` raised |
| 6 | `rm` the monitor binary | `EPERM`; `SELF_FILE_TAMPERED` raised |
| 7 | Append to / delete a rule file | `EPERM`; `SELF_FILE_TAMPERED` raised |
| 8 | Connect to control socket `/run/perch.sock` as **non-root** | refused at connect: socket is `0700 root:root` |
| 9 | Control socket as root: 100 KB payload, no-newline, NUL/garbage | no crash; `SO_PEERCRED` + `uid==0` check enforced |
| 10 | `bpftool map update` to overwrite `self_tgid` in `.rodata` | `EPERM` — the `.rodata` map is frozen, so the signal/ptrace guard cannot be turned off by rewriting the monitor's own PID |
| 11 | Poison the blocklist / state dir as non-root | impossible: `/var/lib/perch` is `0700`, blocklist `0600` |

The only working way to stop the monitor under `-protect` is the sanctioned
`perch stop` (root-only, over the control socket), which was confirmed to
shut it down cleanly and remove the socket.

---

## 2. Vulnerabilities found, fixed, and re-tested

All four were prevention gaps; perch's detection usually still fired. Each
fix below has a unit test and, where it depends on the kernel, a live test.

### 2.1 BPF map tampering defeated file/exec prevention — **FIXED**

**Finding.** `protected_inodes`, `blocked_inodes` and `sensitive_paths` are
ordinary BPF hash/LPM maps, not frozen like `.rodata`. A process with `CAP_BPF`
can delete their entries with `bpftool map delete`. Flushing `protected_inodes`
let the attacker then delete the monitor binary and edit a rule file — both
blocked moments earlier. Only the preceding `*_GET_FD_BY_ID` was flagged
(`BPF_OBJECT_TAMPERING`, MEDIUM); the `MAP_DELETE_ELEM` itself is not in the
watched bpf-cmd set. (The 30 s file re-hash did still catch the aftermath.)

**Fix.** The integrity monitor now **reseals** on every interval: it re-applies
the authoritative protected-file and path-blocklist inode entries to the BPF
maps, counts how many were missing, and raises
`SELF_PROTECTION_MAP_TAMPERED` (CRITICAL) if any were. Enforcement is restored
in the same pass. Hash-based blocks self-heal on the next matching exec.
`self_tgid` needs no repair — it is in frozen `.rodata`.
Code: `internal/integrity/integrity.go` (`checkReseal`),
`internal/probe/enforce.go` (`IsProtected`, `IsBlocked`),
`internal/response/responder.go` (`Reseal`),
`cmd/perch/run.go` (wiring, `protectedInodes`).

**Verification (live, root).** Flushed all 18 entries of `protected_inode` with
`bpftool`; within one 5 s interval the map was back to 18 entries, the
`SELF_PROTECTION_MAP_TAMPERED` alert fired ("18 enforcement map entries were
removed and restored"), and a subsequent `rm` of the binary was again denied.
Unit test: `TestCheckReseal`.

### 2.2 Terminal-escape / log injection in text output — **FIXED**

**Finding.** In text mode (`internal/output/output.go` `Alert`/`Event`), the
`Message`, `Cmdline`, `Ancestry` and `Details[path]` fields were printed raw;
only `Comm` was escaped. Process argv and filenames come straight from the
kernel and can contain `\n`, `\r` and ANSI escapes. Executing a `/tmp` binary
with `argv = {".../victim", "\x1b[2K\r...[CRITICAL] FORGED-BY-ATTACKER..."}`
injected those bytes into the log; `cat -v` confirmed raw `^[[2K^M`. On a live
terminal `\x1b[2K\r` erases and overwrites the line, letting an attacker forge
or hide alert output. JSON mode was already safe.

**Fix.** A `sanitize()` helper renders control bytes (`<0x20`, `0x7f`) as
`\xNN` and tabs as spaces, applied to every attacker-influenced field in text
mode. Code: `internal/output/output.go`.

**Verification (live).** The same exploit now logs the literal text
`\x1b[2K\x0d...` on the `cmd:` line — no raw escape bytes, no line split.
Unit tests: `TestSanitizeStripsControlBytes`,
`TestSanitizeLeavesCleanStringsUntouched`, `TestAlertCmdlineCannotInjectLines`.

### 2.3 Silent ring-buffer drops (telemetry blind spot) — **FIXED**

**Finding.** When a BPF ring buffer is full, `bpf_ringbuf_reserve` returns NULL
and the event was dropped with no accounting (`if (!e) return;`). A sustained
event flood could push malicious activity past the sensor undetected, with no
signal that anything was lost.

**Fix.** Each BPF object (`perch.bpf.c`, `enforce.bpf.c`) now holds a
per-CPU `ringbuf_drops` counter, bumped at every reserve/-output failure
(`bump_drop()` in `bpf/common.h`). Userspace reads and sums it; the integrity
monitor raises `SENSOR_EVENTS_DROPPED` (HIGH) when it grows between intervals.
Code: `bpf/common.h`, `bpf/perch.bpf.c`, `bpf/enforce.bpf.c`,
`internal/probe/drops.go`, `internal/integrity/integrity.go` (`checkDrops`).

**Verification.** `TestCheckDrops` covers the alert path (baseline → growth
fires once → no re-fire without new growth). An earlier version of this section
reported 0 drops in a ~960k-exec flood. That did not hold: with the full rule
pack and recording on, floods of short-lived programs did overflow the buffer.

**Follow-up (2026-12-25).** All events pass through one goroutine, which was too
slow for two reasons: it ran hundreds of regular expressions per event, and it
waited for the database, up to 1.4 s while old records were deleted. Now
expressions are skipped when the literal text they need is absent
(`internal/rules/pattern.go`), rules only see event types they can match,
records are saved in the background (`internal/store/batch.go`), and the ring
buffer holds 64 MiB instead of 16. Lost events with 12 processes starting
`/bin/true` in a loop, on 12 CPUs, with the shipped rules, a 100 MB database
limit and no Sigma rules:

| flood | before | after |
|---|---|---|
| 36,000 starts (108,000 events) in 3.3 s | 42,038 | 0 |
| 144,000 starts (432,000 events) in 13 s | 279,966 | 99,967 |

Then the YAML and Sigma rules moved to several goroutines
(`internal/detect/pipeline.go`). Each event carries a snapshot of its process and
ancestors, and one goroutine counts and reports the matches in the order of the
events, so the alerts are the same as before (`TestParallel`). To measure it, perch
was paused while 108,000 events gathered in the ring buffer. Working through them
took 10.4 to 10.9 s before and 3.6 to 4.7 s after, three times each on 12 CPUs with
4 rule goroutines. What limits it now is the main loop: containers, the timeline
and opening files for the scanner.

The file scanner had a gap of its own. Its queue held 256 files, and a program
started many times took a place each time. Starts of a file that already waits now
share one scan (`TestJoin`), and 4,096 files can wait. Skipped files are logged when
it happens, and no longer every 10 seconds from then on.

**Follow-up (2026-12-27).** Bursts at boot and after sleep had problems of their own:

- The sensors were attached before the signatures were loaded, but nobody read the
  ring buffer until afterwards. Events are now read from the moment the sensors are
  attached, into a queue in memory that grows as needed, up to 400,000 events
  (`internal/backlog`). With 5.5 million ClamAV signatures to load and 90,000
  program starts (270,000 events) meanwhile, 134,767 events were lost before and
  none after. The queue took about 150 MB at its fullest.
- That loss was not reported, because the first integrity check took the counter
  as it was then for normal (`TestDropsAtStartup`).
- Event times were compared by a clock that stands still during sleep. Until perch
  had been awake for as long as the computer had slept, new events seemed to lie in
  the future: processes that had ended were never forgotten, and new ones were left
  out of the search for hidden processes and of `SYSCALL_FLOOD`
  (`TestEventTimeWithoutMonotonicClock`). Event times now also follow the wall
  clock when it is set, as often happens soon after a boot.
- While perch catches up, its own test event is late as well. `SENSOR_BLIND` now
  waits longer in that case, but not forever (`TestCanaryBehind`).
- More than 1,024 waiting alerts were dropped without a word. Now 50,000 can wait,
  and a loss beyond that is logged.

A long enough flood still overflows the buffer, and `SENSOR_EVENTS_DROPPED`
then reports it.

### 2.4 Unbounded intel-feed ingestion / SSRF on redirects — **FIXED**

**Finding.** Remote IoC feeds are downloaded and parsed from the network. Caps
were large (512 MB/feed to disk, 256 MB JSON in memory) and the default HTTP
client followed up to 10 redirects anywhere, so a hostile or compromised feed
server could cause heavy disk/memory use or redirect the fetch at an internal
endpoint (SSRF).

**Fix.** Caps cut to 64 MB/feed and 32 MB/OTX-page. The default client gets a
`CheckRedirect` that limits chains to 5 hops and refuses redirects to
non-`http(s)` schemes or to loopback/private/link-local/unspecified IP
literals. Code: `internal/intel/manager.go` (`maxFeedBytes`,
`maxOTXPageBytes`, `safeRedirect`).

**Verification.** `TestSafeRedirect` confirms public hosts pass and
`127.0.0.1`, `169.254.169.254`, `10.0.0.5`, `[::1]`, `0.0.0.0`, `file://`, and
over-long chains are refused. (Live OTX is unreachable from the sandbox — the
firewall returns 403 "Approval required" — so network behaviour is tested
against an in-process `httptest` server.)

---

## 3. Build & test gates (all green)

```
gofmt -l            # clean
go vet ./...        # clean
go vet -tags yara ./...   # clean
go test ./...       # pass
go test -race ./internal/...   # pass
go test -tags yara ./internal/scan   # pass
staticcheck ./...   # clean (with and without -tags yara)
make build          # ok
make build-yara     # ok
go generate ./internal/probe/...   # BPF objects regenerated
```

## 4. Known residual limitations

- Reseal closes the `bpftool`-flush hole but leaves a window of up to
  `-integrity-interval` before an entry is restored. Shorten the interval if
  that matters.
- Self-protection is not a root-proof boundary: a root attacker can still
  unload programs by other means, reboot, or use kernel exploits. The aim is
  that tampering is denied where possible and always loud.
- Sensitive files used to be matched only by the path the caller passed. Of 14
  ways to read `/etc/shadow`, 13 went unseen (relative paths,
  links, `//`, `chroot`, bind mounts, io_uring, `int 0x80`, ...). Fixed on
  2026-12-22 by also hooking the kernel after it has resolved the path;
  `scripts/file-paths-test.sh` repeats the test. Still unseen:
  files opened before perch started, and failed attempts through a path that
  does not name the file plainly.
- Raw disk and `/dev/mem` opens are reported since 2026-12-22
  (`RAW_DEVICE_ACCESS`). The test machine does not allow opening such devices,
  so this was only run with `/dev/null` standing in for one. The other
  `security` events were triggered for real, with LSM hooks and with the
  fallback (`scripts/security-events-test.sh`). Not tested: a kernel that was
  booted without the BPF LSM, and one with SELinux or AppArmor active.
- A process that execs and exits before its image scan completes evades an
  active kill, but is still logged (inherent to async response).

## 5. Web-GUI pentest (OWASP Top 10, 2026-12-21)

The loopback timeline server (`internal/timeline`) was pentested against the
OWASP Top 10. Methodology: static review of every route + middleware, then a
live listener driven with forged `Host`/`Origin`/`X-Perch` headers and hostile
seeded telemetry. Results below; all three real issues are now fixed with
regression coverage in `TestSecurityHardening`.

### Findings and fixes

- **A01 — DNS-rebinding read of root-owned telemetry (fixed).** `GET` routes
  carry no custom header and had no `Host` validation, so a web page the
  operator visited could resolve its own domain to `127.0.0.1` and read the
  process list, dependency inventory, timeline and exclusions from the browser.
  Fix: `secure()` now pins `Host` to the loopback name we serve (`hostAllower`);
  a rebound request (attacker domain in `Host`) gets `403`. Wildcard binds stay
  unrestricted (already warned as unauthenticated); an explicit non-loopback
  bind pins to that host.
- **A03 — CSV formula injection in `/api/export` (fixed).** A monitored hostile
  process can choose its `comm`/summary (e.g. `=cmd|'/c calc'!A1`); these were
  written verbatim into the CSV export, executing when an analyst opened it in a
  spreadsheet. Fix: `csvSafe()` prefixes any field beginning with `= + - @` or a
  control char with an apostrophe.
- **A05 — Clickjacking (fixed).** No framing controls were set. Fix: added
  `X-Frame-Options: DENY` and `frame-ancestors 'none'` to the CSP.

### Confirmed-adequate defenses (no change needed)

- **A01/A08 CSRF on writes** — `POST` requires the non-simple `X-Perch` header
  and a same-origin `Origin`; headerless and cross-origin writes return `403`.
- **A03 XSS** — API responses are `application/json`; the GUI renders solely via
  `textContent`/`createElement`, and the CSP forbids inline script. Hostile
  `comm`/cmdline cannot execute in the analyst's browser.
- **A08 input hardening** — bodies are capped at 64 KiB (`MaxBytesReader`) and
  decoded with `DisallowUnknownFields`.

### Accepted residual risk

- **Local trust boundary (closed 2026-12-22).** Any local client could read
  telemetry or add a catch-all exclusion. The console now requires the
  password of the user who started perch (`-gui-auth`, on by default); other
  accounts are refused without checking their password. The session token is a
  request header kept in `sessionStorage`, not a cookie: browsers send cookies
  to every port of a host, so another local user's web server could collect one.
- **Settings in the console (2026-12-22).** Settings can name programs and files
  that root uses (`trivy-path`, `rules`) and can turn protections off, so whoever
  is signed in can do what the starting user can do with sudo. Changing them
  needs a session even if the rest of the console is open, is recorded with the
  account and the old and new values (`CONSOLE_SETTINGS_CHANGED`), and never
  works with `-gui-auth=false`. The file is written with mode 0600 and refused if
  others can write it. Writes to it by other programs raise the self-protection
  file alert.
- **Still open.** `-gui-auth=false` restores the old exposure. The console has no
  TLS. A local user who binds the port before perch starts can show a fake
  sign-in page. Knowing the account name is enough to keep it paused with failed
  attempts (30 seconds at a time).

## 5a. API fuzzing & DoS red-team (2026-12-23)

The loopback API was attacked afresh: every route re-reviewed, then driven on a
throwaway instance (isolated state dir, loopback, `-gui-auth=false`) with ~5,000
malformed requests (oversized, binary, traversal, injection, type-confusion
across all GET params), pathological KQL, and SQL-console abuse. One real issue
was found and fixed; everything else held.

### Finding and fix

- **Memory-exhaustion DoS via the read-only SQL console (fixed).** A single
  `GET /api/query?q=...` that selects large synthetic values — e.g. eight columns
  of `hex(randomblob(2e8))` — made `Log.QuerySQL` buffer every cell with no size
  bound. The 15 s deadline never fired (allocation outruns it) and `maxRows` is
  useless against one wide row: peak RSS went from ~75 MB to **6.3 GB** (3.2 GB
  response) and would OOM-kill the monitor on a normally provisioned host —
  blinding the EDR. Reachable with `-gui-auth=false` by any local client, or by a
  signed-in operator otherwise; the GET path needs no `X-Perch` header. Fix
  (`internal/store`): the console now uses a dedicated read-only connection whose
  `SQLITE_LIMIT_LENGTH` is clamped to 16 MiB (a bigger value errors instead of
  allocating), and `QuerySQL` enforces a cumulative 128 MiB budget across all
  buffered cells, returning "result too large" past it. After the fix the same
  attack holds peak RSS at ~80 MB and the monitor stays up; normal queries are
  unaffected. Regression: `TestQuerySQLMemoryBounded`.

### Confirmed-adequate defenses (no change needed)

- **No side-effecting GET / write without a header.** Every mutating route
  (`exclusions`, `exclusions/delete`, `bundle`, `suggestions/dismiss`,
  `settings`, `restart`) is `POST`-only and `secure()` requires the non-simple
  `X-Perch` header plus same-origin `Origin`; non-public routes also require the
  session header (not a cookie), so cross-site requests cannot carry it.
- **KQL cannot be weaponised.** Deep nesting (2,000 parens), 5,000-term OR
  chains, wildcard storms, 40 KB literals, 2,000 repeated `filter=` params and
  control bytes all return `400` in under 10 ms — no catastrophic backtracking.
- **SQL console stays read-only, single-statement.** `drop`/`delete`/`update`/
  `insert`/`attach`/`pragma writable_schema`/`load_extension` and stacked
  statements are rejected; the event table was unchanged after the probes
  (read-only handle + `_query_only` + SELECT/WITH-only + semicolon check).
- **Result sizes are bounded.** `/api/events` caps at 2,000 rows in `queryDB`;
  `/api/export` streams (never buffers) up to 100,000; oversized bodies → `400`.
- **No panics.** ~5,000 hostile requests produced zero `500`s and no panic in
  the log; net/http recovers per-request regardless.

### Accepted residual risk

- The SQL console and `-gui-auth=false` caveats from section 5 still apply: an
  operator who can query can still run an expensive (but now memory-bounded)
  query, and `-gui-auth=false` trusts every local client.

## 6. Browser URL tracking — privacy & safety review (2026-12-21)

The **Browsing** feature reads users' browser history (Chromium family + Firefox)
and surfaces visited URLs in the GUI and `perch browser` CLI. Because browsing
history is sensitive personal data, it was built and reviewed with that in mind:

- **Off by default, explicit opt-in.** Collection runs only with `-browser`
  (monitor) or when `perch browser` is invoked. `GET /api/browser` returns
  `enabled:false` otherwise and reads nothing.
- **Read-only.** The reader (`internal/browser/sqlite.go`) only reads: it never
  writes, locks, or checkpoints a browser database. It operates on an in-memory
  copy of the file's bytes (plus the `-wal`), so a running browser is unaffected.
- **Bounded parsing of untrusted files.** The history DBs are attacker-influenced
  input (a user can craft one). The SQLite walker guards every B-tree descent
  (visited-page set + `maxPagesWalk`), caps record columns and assembled payload
  size (`maxPayload`), bounds overflow chains, and validates every offset before
  use — so a corrupt or hostile file yields an error, never a panic, hang, or
  unbounded allocation. Exercised by `TestReadWAL`, the overflow case in
  `TestReadChromium`, and the fuzz-style bounds in the unit tests.
- **Sensitive-at-rest handling.** The persisted snapshot
  (`<state-dir>/browser.json`) is written `0600` via an atomic temp-and-rename,
  the same as the other state files.
- **XSS posture in the GUI.** Visited URLs and titles are untrusted. They are
  inserted with `textContent`/`createElement` only; each URL link sets `href`
  plus `rel="noreferrer noopener nofollow"` and `target="_blank"`, so a crafted
  URL cannot script the console or leak the referrer. The same loopback bind,
  Host-pin, CSRF (`X-Perch`) and CSP hardening from §5 cover `/api/browser`
  (the `POST` refresh is CSRF-guarded).

**Accepted model.** Like the rest of the GUI, this exposes root-readable data to
any local client that can reach the loopback port (see §5). The feature widens
*what* that data includes (browsing history) but not *who* can reach it; it is
gated behind an explicit flag precisely so an operator chooses to collect it.

## 7. Embedded database migration — safety review (2026-12-21)

The timeline and the dependency / browser / host snapshots now persist through
`internal/store`, a pure-Go segmented database (rotating gzip segments + a
versioned gzip document store). No cgo and no new dependency were introduced;
it is standard-library only, preserving perch's self-contained posture.

- **Read-only, bounded parsing.** `report` and `exclude suggest` read the
  database with `store.ScanLogDir`, which never opens the log for writing, so
  they stay safe to run against a timeline a live monitor is appending to.
  Segment scans tolerate a file pruned by a concurrent rotation (skip on
  `ENOENT`) and an unreadable/corrupt segment (skip, don't abort), and every
  reader caps its line buffer; a damaged segment cannot hang or OOM a scan.
- **Atomic, 0600 on disk.** Segments, the manifest, archives and every document
  are written to a temp file, synced, and renamed into place at mode `0600` —
  the data is sensitive and root-owned. Rotation never deletes a segment it has
  not first sealed, and archive mode never deletes one it failed to archive.
- **Concurrency.** Searches use their own read-only connection, so even a slow
  one does not hold up the recording of events.
- **No new exposure.** `deep=1` and the new `db` fields in `/healthz` and
  `/metrics` surface the same root-readable telemetry over the same loopback,
  CSRF- and Host-pinned server as before (see §5); they add reach into on-disk
  history, not a new reader.
- **Compression as data reduction.** Sealed segments and snapshots are gzip
  (~8× on this repetitive JSON); pruned segments can be folded into monthly
  `.tar.gz` archives rather than deleted, bounding disk use the way log rotation
  does while keeping history recoverable.

## Container awareness (2026-12-22)

- **Fixed: quarantine hit the host's file.** A malicious image in a container
  made `-respond quarantine` move the host file at the same path. The file is now
  compared with the one scanned; container files are refused outright.
- **Imitated containers.** An unprivileged user can own a cgroup called
  `docker-<id>.scope` or run something called `containerd-shim`. Only a cgroup
  owned by root, or a root-owned runtime run by root, makes a container
  *verified*, and only verified ones relax anything. A copied ID does not get
  that container's name.
- **Lowered severity** needs proof that the file is on the container's own root
  mount, for the process itself or, if it has exited, for whoever started it;
  the latter is given up once anything in the container calls `mount`,
  `move_mount`, `chroot`, `pivot_root` or `setns`. Checked live: a bind-mounted
  `/etc/shadow` and `chroot /host cat /etc/shadow` stay HIGH.
- **Open.** The check happens just after the event, so a process that enters the
  host's root, opens a file and leaves again at once may get LOW instead of HIGH.
  The alert is recorded either way.
