# Ring-0 hardening — review findings and task plan

This document is the output of a design review of perch across four axes —
**architecture, detection logic, signatures (and their update path), and
dependency scanning** — conducted against a deliberately hard threat model.
It is a **task plan for future agents**, not a changelog: nothing here has been
implemented yet.

## Lens (the review's settled premises)

1. **Bar — a kernel-capable (ring-0) adversary is in scope.** A finding is
   anything that lets commodity *or* kernel-level malware blind, evade, or
   outlast perch. The honest ceiling is stated plainly: an eBPF/userspace EDR
   cannot *prevent* a ring-0 attacker from eventually winning. The wins are
   therefore (a) making any blinding **loud and attributable** out-of-band, and
   (b) closing the cheap gaps so only a *competent* r0 attacker gets through.
2. **Output — findings → tasks, no code yet.** Each task is independently
   dispatchable, with its dependency and acceptance criteria stated.
3. **Ethos is a hard constraint.** Pure-Go, read-the-machine-directly, minimal
   dependencies. YARA (cgo + libyara) is the sole sanctioned exception. Any task
   that adds a dependency must justify the break explicitly; those are marked.

## What already exists (dedupe against this)

- `internal/integrity` already detects: foreign BPF programs, kprobe/ftrace
  hook *additions*, kernel taint changes, hidden modules (`/sys/module` vs
  `/proc/modules`), hidden processes (`/proc/<pid>` vs listing), `LD_PRELOAD`,
  self-trace/self-signal, BPF link/map tampering + map reseal, sensor-blind
  canary, and ring-buffer drops (`SENSOR_EVENTS_DROPPED`). **Caveat:** every one
  of these reads `/proc` and `/sys` through ordinary syscalls — the exact
  interfaces a kernel rootkit hooks — so r0 detection today is reactive and
  self-defeating at the top of the threat model.
- Detection: `kexec_*` and `io_uring_setup` have rules; module loads are caught
  via **file writes** to `/lib/modules` + autoload dirs; `bpf` is in the syscall
  table. No *direct* syscall detection on `init_module`/`finit_module`/
  `create_module` or `bpf(BPF_PROG_LOAD)`; nothing fires on tracing being
  disabled via `/sys/kernel/tracing/*`.
- Signatures: intel feeds are HTTPS + SSRF-safe + cached; ClamAV CVDs download
  over HTTPS but perch **only checks the `ClamAV-VDB:` header + version — no MD5
  or RSA signature verification**. Rule/Sigma/YARA packs are hashed *after*
  startup (tamper-evident post-launch), not provenance-verified at first load.
- Dependency scanning: OS packages + images, offline OSV / local-only trivy;
  the OSV index download itself is unverified; only OS packages/images covered.

## Cross-cutting requirements (apply to every detection task, stated once)

A new finding needs: a `detect.Meta` with MITRE mapping; exclusion-allowlist
support (`internal/exclude`); GUI + timeline surfacing; unit tests; README +
SECURITY-TESTING.md updates; and the standing journal + commit-to-`master` step
(never push).

---

## Track A — r0 tamper-evidence (signed dead-man's-switch)

> **Status: implemented (A1–A6).** `internal/attest` holds the forward-secure
> hash chain (A1), the state-digest producer (A2), a pluggable sink with remote
> syslog-over-TLS (A3) plus store and append-only-file sinks (A4), the verifier
> (A5, exposed by `perch-beacon verify`), and a `Watcher` for peer mutual-watch
> (A6, exposed by `perch-beacon watch`). It is wired into `perch` via `-attest`,
> and a standalone **`perch-beacon`** binary runs the heartbeat on hosts without
> the eBPF sensor — in particular **Raspberry Pi** (verified under emulation on
> arm64, armv7 and armv6: forward security, tamper detection, a sequence gap,
> silence, and mutual-watch alarms all behave). A6 lets two hosts each emit a
> heartbeat into a file the other reads and watch the peer's chain, so a silenced
> or tampered peer raises an alarm locally; liveness is measured by the entry's
> own authenticated timestamp (not read time), and interior chain corruption is
> reported rather than silently truncated.

The single biggest honest gain against r0: accept that the kernel can eventually
blind perch, and make doing so impossible to do *quietly*. The crux is the
signing model — a static on-box key is worthless because r0 steals it and
rewrites history, so the chain is **forward-secure**.

- **A1 · Forward-secure hash-chain core.** New `internal/attest`. Ratchet
  `kₙ₊₁ = H(kₙ)`, HMAC-SHA256 per entry, `prev-hash` chain + monotonic counter,
  wipe `kₙ` after use. Optional ed25519 per-entry signature when an operator key
  is configured (third-party verification).
  - Depends: none (foundational).
  - Accept: a stolen *current* key cannot forge or alter any entry before
    capture, and a dropped/removed entry shows as a counter/hash gap; property
    tests prove both.
  - Ethos: pure stdlib `crypto/*`.
- **A2 · Signed state-digest producer.** Periodic digest of {config hash, loaded
  rule/signature hashes, live BPF program IDs, integrity baseline, drop
  counters} fed as an A1 entry.
  - Depends: A1.
  - Accept: digest changes exactly when monitored state changes; deterministic
    for identical state.
- **A3 · Pluggable sink + remote syslog.** Sink interface; RFC 5424 over
  TCP+TLS to an external collector (the off-box channel is where the value
  lives).
  - Depends: A1.
  - Accept: entries delivered in order; connection loss is itself recorded and
    alerted locally.
- **A4 · Local append-only chain sink.** In `internal/store`; useful with a
  separate verifier / forensics.
  - Depends: A1, store.
  - Accept: survives restart; a verifier can replay and validate the chain.
- **A5 · External-verifier reference + silence/divergence alerting.** Documented
  off-box consumer that alarms on gap, stall, or bad MAC.
  - Depends: A1, A3.
  - Accept: detects a single-entry deletion and an N-interval silence.
- **A6 · Peer-perch mutual watch.** *(Done.)* Two perch instances watch each
  other's heartbeat: `attest.Watcher` + `perch-beacon watch -peer-seed -chain
  -interval [-grace -poll -once]`. Raises PEER_SILENT / PEER_CHAIN_BROKEN /
  PEER_CHAIN_UNREADABLE.
  - Depends: A3.
  - Accept: healthy peer OK; stale chain → silent; MAC/interior tamper →
    alarm (all four verified end-to-end, incl. under arm64 emulation).

## Track B — kernel-provided integrity (IMA / TPM)

Ingest integrity sources perch does not generate itself, to catch tampering its
own hashing cannot see (including pre-start).

- **B1 · IMA measurement-log consumer.** *(Implemented.)* Parse
  `/sys/kernel/security/ima/ascii_runtime_measurements`, baseline, raise on
  unexpected measurements.
  - Depends: none.
  - Accept: flags an injected measurement against baseline; clean no-op when IMA
    is absent.
  - Ethos: dependency-free sysfs read.
  - **Done:** `internal/integrity/ima.go` folds the IMA log to path→latest-hash
    and raises `IMA_MEASURED_FILE_CHANGED` (high) when a path perch has already
    seen is re-measured with a different hash (contents changed) — tamper
    evidence the kernel produced that a userspace rootkit cannot suppress once
    logged. A brand-new path is recorded silently (IMA measures new files
    constantly). Wired via `-ima` (default on with `-integrity`); a clean no-op
    where IMA is not enabled. Pure-Go sysfs read, so it also builds for the Pi.
- **B2 · TPM PCR quote attestation.** *(Done.)* Behind a `tpm` build tag via
  `github.com/google/go-tpm`. A PCR quote is the only on-box integrity source a
  ring-0 adversary cannot forge: the attestation key never leaves the TPM.
  - Depends: none (parallel to B1).
  - Accept: produces a verifiable quote where a TPM exists; absent cleanly
    otherwise.
  - Ethos: **deliberate, isolated dependency exception** — mirrors the YARA
    precedent (build-tagged, optional). Justified: no stdlib TPM, and
    hand-rolling TPM2 marshalling would be large and bug-prone. Verified: the
    default binary does **not** link go-tpm (`go tool nm` clean); only the
    `-tags tpm` build does.
  - **Done:** `internal/attest/tpm.go` (tag `tpm`) creates an ECC-P256
    restricted-signing attestation key under the endorsement hierarchy and
    exposes `TPMQuoter.Quote(nonce, pcrs)` → a self-contained `TPMQuote` (AK
    public, signed TPMS_ATTEST, ECDSA R/S) plus `VerifyQuote(quote, nonce)`,
    which checks the signature, the nonce (anti-replay) and returns the attested
    PCR digest — all offline, no TPM needed to verify. `perch-beacon run -tpm
    [-tpm-device D] [-tpm-pcrs L]` folds a fresh quote into each heartbeat, and a
    tpm-tagged `perch-beacon verify` enforces it: it pins the AK fingerprint and
    PCR digest on first sight (TOFU) and fails on a bad/forged quote, a nonce
    mismatch, or a later change of key or measured state. (A non-tpm build of
    verify notes once that quotes are present but it cannot check them.) This
    matters because the chain MAC alone only proves the payload was not altered
    by someone without the chain key — but a ring-0 host *has* that key and can
    emit a well-formed heartbeat lying about its state; it cannot forge the TPM
    signature over the PCRs, so the quote is what catches a host lying about
    itself.
    `OpenTPMQuoter` accepts a `/dev/tpmrm0` device or an swtpm unix socket (vTPM
    in VMs/containers). Demonstrated end-to-end against a software TPM (swtpm):
    quote→verify round trip, tamper and nonce-mismatch rejection, and a PCR
    digest that changes after `PCRExtend` (so TOFU would alarm). `make
    beacon-tpm` builds the TPM-enabled beacon.

## Track C — direct kernel-ingress detection

> **Status: implemented.** Two new rules in `rules/syscalls.yml`, auto-watched
> and allowlist-scoped: `KERNEL_MODULE_LOADED_SYSCALL` (C1 — `init_module` /
> `finit_module` by a non-loader process, catching a module loaded from memory
> or an fd with no `/lib/modules` write) and `BPF_PROG_LOAD_SYSCALL` (C2 —
> `bpf(BPF_PROG_LOAD)`, `arg0==5`, by a process outside the known-loader
> allowlist). Program-type filtering is not possible at the syscall boundary
> (the `bpf` attr is behind a pointer the sensor does not deref), so C2
> complements the integrity poller's `BPF_PROGRAM_LOADED` rather than replacing
> it; watching `bpf` is higher-volume, so the rule is disable/exclusion-friendly
> and documented as such.

Promote the vectors caught only indirectly today to first-class syscall
detections, scoped to control noise (Q4: allowlist + program-type filtering,
medium severity, exclusion-friendly).

- **C1 · Module-load syscall detections.** Ensure `init_module`,
  `finit_module`, `create_module` reach the event path; rule scoped to
  non-allowlisted loaders.
  - Depends: none (may require an eBPF syscall-watchlist edit).
  - Accept: fires on a module loaded with no `/lib/modules` write; silent for
    allowlisted loaders (systemd, container runtimes, perch).
- **C2 · Foreign `bpf(BPF_PROG_LOAD)` at syscall time.** tracing / LSM / kprobe
  / raw-tracepoint / perf program types loaded by non-allowlisted PIDs; dedupe
  against the integrity poller (which polls program IDs after the fact).
  - Depends: C1 plumbing.
  - Accept: fires on a foreign tracing-prog load; silent for perch + allowlisted
    runtimes.

## Track D — detect the lights being turned off

> **Status: D1 done (pre-existing), D2 and D3 implemented.** D1 — writes to
> `/sys/kernel/tracing`, `/sys/kernel/debug/tracing`, the kprobes dir and
> `ftrace_enabled` were already covered by the shipped `TRACING_SUBSYSTEM_TAMPER`
> rule; its tracer allowlist was broadened (perfetto/traced/lttng/rasdaemon/…).
> D2 — `internal/integrity` now detects kprobe/uprobe **removal** (instrumentation
> torn down, e.g. `echo > kprobe_events`), via a new `KPROBE_OR_FTRACE_HOOK_REMOVED`
> finding, excluding the churny `enabled_functions` list. D3 — a low/advisory
> `BASELINE_EVASION_SUSPECTED` heuristic flags activity held just below the
> behavioural maturity gate (slow-and-low), so novelty detection can't be
> starved silently.

- **D1 · Anti-tracing write detections.** Add `/sys/kernel/tracing/*` and
  `/sys/kernel/debug` control files to the sensitive-path set; rules for
  `tracing_on`, `*/enable`, and `kprobe_events` clears.
  - Depends: none.
  - Accept: fires on `echo 0 > tracing_on`; sensitive-map-entry cost bounded to
    control files, not the whole tree.
- **D2 · Hook *removal* detection.** Extend integrity `checkHooks` (today
  detects additions) to kprobe/ftrace disappearance.
  - Depends: none.
  - Accept: fires when a baselined hook vanishes.
- **D3 · Slow-and-low baseline-evasion heuristic.** *(Done.)* Flag an exe whose
  activity repeatedly sits just under `internal/behavior` thresholds.
  - Depends: none.
  - **Done:** `internal/behavior` learns a per-exe baseline and only judges
    novelty once a dimension *matures* (≥ `MinObs` observations over ≥ `MinAge`).
    A ring-0-aware adversary can evade that by keeping a dimension's activity
    just below `MinObs` so it never matures and a malicious novel child/conn is
    never judged novel. `Profiler.stalledDim` + the `evasionRule`
    (`BASELINE_EVASION_SUSPECTED`, **low/advisory**, no response) fire once per
    (exe, dimension) when observations plateau in `[75% of MinObs, MinObs)`
    across at least `StallSpan` (default `MinAge*16`; `-behavior-stall-span`,
    negative disables). Deliberately low-severity and honest: a rarely-active
    benign program can look the same, so this is a hunting hint, not a confident
    detection or an autoblock. It records nothing itself (read-only over the
    baseline the existing rules build).

## Track E — signature-database verification

> **Status: implemented (E1–E3).** `internal/clamav/verify.go` verifies a
> downloaded CVD's body MD5 (E1) and its RSA digital signature against ClamAV's
> real embedded public key (E2, a faithful pure-Go `math/big` port of
> libclamav's `cli_versig`/`cli_decodesig`); the updater verifies by default and
> rejects a download that fails, with `-skip-verify` / `Updater.SkipVerify` to
> opt out. `internal/deps/osv.go` records per-ecosystem provenance (sha256,
> size, advisory count) and refuses a sync whose advisory count collapses
> versus the last good index (E3, the realistic "truncated/neutered download"
> attack), overridable with `vulndb sync -force` / `deps.ForceSync()`. Note: the
> E2 RSA mechanism is proven against a controlled keypair in tests; an
> end-to-end check against a live ClamAV CVD is pending CDN access (the mirror
> is firewall-gated here), but the algorithm matches ClamAV's source exactly.

Concentrate real cryptographic work on ClamAV; be honest that OSV is unsigned
upstream.

- **E1 · ClamAV CVD MD5-over-body check.** `internal/clamav`.
  - Depends: none.
  - Accept: rejects a body-tampered CVD; accepts a genuine one.
- **E2 · ClamAV RSA signature verification.** Embed ClamAV's published RSA
  public key; reproduce freshclam's check.
  - Depends: E1.
  - Accept: rejects a validly-MD5'd but wrongly-signed CVD.
  - Ethos: pure `crypto/rsa`.
- **E3 · OSV download integrity.** TLS-pin + a locally pinned content hash that
  flags silent changes. **Document** that OSV's `all.zip` carries no upstream
  signature, so this is change-detection, not provenance.
  - Depends: none.
  - Accept: flags a changed `all.zip` against the recorded hash.

## Track F — rule / intel provenance

> **Status: implemented.** `internal/rules/provenance.go` builds a manifest of
> per-file SHA-256 over the rule pack, signs it with ed25519, and verifies both
> the signature and every file hash (catching changed, missing *and* planted
> files) before any rule loads. CLI: `perch rules keygen|sign|verify`. Wired
> into rule loading via `-rules-pubkey` (+ optional `-rules-manifest`, default
> `<rules-dir>/manifest.sig`); off unless a public key is configured, and fails
> closed on any mismatch. The trusted key is the one the operator supplies, not
> the key embedded in the manifest. (Scope note: covers the `-rules` YAML pack;
> downloaded intel feeds are third-party and unsigned, so not in scope here.)

- **F1 · ed25519 signed manifest + load-time verification.** A manifest of
  per-file SHA-256 signed with ed25519; a `perch rules sign` subcommand;
  load-time verification gated by `-rules-pubkey` (off unless a key is
  configured — default stays the current post-startup hashing).
  - Depends: none (touches rule loading).
  - Accept: load fails closed on a swapped rule file when a pubkey is
    configured; behavior unchanged when it is not.
  - Ethos: pure `crypto/ed25519`.

## Track G — dependency-scanning breadth (posture only)

> **Status: implemented.** `verCompare` now dispatches npm/Go (and
> crates.io/RubyGems/Packagist/Hex/Pub) to a SemVer comparator and PyPI to a
> PEP 440 comparator (`internal/deps/langver.go`), so OSV's language-ecosystem
> ranges match correctly. `internal/deps/lockfiles.go` parses
> `package-lock.json` (v1/v2/v3), `requirements.txt` (exact `==` pins) and
> `go.sum` into `(ecosystem,name,version)` tuples and matches them against the
> offline OSV index, skipping vendored `node_modules`/`vendor` trees. CLI:
> `perch deps -lockfiles DIR` (needs `perch vulndb sync -ecosystems npm,PyPI,Go`
> first). Kept to visibility/supply-chain, not a runtime mechanism. Comparators
> are tested; note the PEP 440 implementation is a pragmatic subset (epoch,
> release, a/b/rc pre-releases, .post, .dev) rather than the full grammar.

Kept narrow: visibility/supply-chain, not a runtime r0 mechanism.

- **G1 · Extend OSV sync to npm / PyPI / Go ecosystems** (OSV-native).
  - Depends: none.
  - Accept: the synced index contains the new ecosystems.
- **G2 · Pure-Go lockfile parsers.** `package-lock.json`,
  `requirements.txt`/`poetry.lock`, `go.sum` → the existing OSV matcher.
  - Depends: G1 + existing scanner.
  - Accept: a known-vulnerable pinned dependency is reported; a clean lockfile
    yields none.

---

## Scheduling

**Parallelizable immediately (no dependencies):**
A1, B1, B2, C1, D1, D2, E1, E3, F1, G1 — ten independent starts.

**Sequential chains:**
A1 → A2 / A3 / A4 → A5 → A6 · C1 → C2 · E1 → E2 · G1 → G2.

**Priority order if done serially:**
A (A1–A4) → E (E1–E3) → C → D1/D2 → B1 → F1 → G → then B2 / A5 / A6 / D3.

**Progress:** every track is implemented — A (A1–A6), B1, B2, C, D1/D2/D3, E,
F1 and G.
