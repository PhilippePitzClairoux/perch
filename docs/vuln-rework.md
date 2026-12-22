# Vulnerability scanner rework

Status: **implemented** (all tracks V1–V7 landed 2026-12-21).
Date: 2026-12-21.

> Outcome: V1 fixed the flag-order bug that produced "zero findings"; V2 corrected
> the range model (SEMVER + intervals + last_affected); V3 added CVSS v4 scoring
> (host-scan unknowns 41% → 29%); V4 made trivy an SBOM producer with OSV the sole
> matcher and a pure-Go fallback; V5 streamed the sync; V6 proved npm/PyPI/Go on
> real advisories (django 2.2.0 → 66 CVEs, golang.org/x/text v0.3.0 → its CVEs);
> V7 fixed reporting (the `none` bucket, text output) and these docs. The one part
> exercised only by fixture here is the live trivy SBOM invocation — trivy is not
> installed in the dev sandbox — so the purl→ecosystem mapping is the most likely
> thing to need a tweak against real trivy output on a host that has it.

The vulnerability scanner is the weakest part of `perch deps`. In practice it
reports no vulnerabilities on a host that has hundreds, and the trivy path finds
no images even when images are present and running. This document records what
is actually wrong — with evidence from live reproduction — the agreed target
architecture, and a dependency-ordered task plan. No code changes land until
this plan is approved.

## Agreed design (from grilling, 2026-12-21)

- **Primary target:** correctness. The engine must find real vulnerabilities and
  stop emitting noise/false positives, not just "run".
- **Division of labour:** **trivy is an SBOM / discovery engine; OSV is the sole
  vulnerability matcher.** When trivy is present it enumerates images and emits
  their components (OS packages + in-image language deps, all runtimes) with its
  *own vulnerability scanning disabled*; perch feeds those components to the OSV
  matcher. Trivy's vuln DB is never consulted — which also removes trivy's DB
  download and the `--image-src` argument as failure surfaces.
- **Offline fallback:** when trivy is absent, fall back to perch's pure-Go
  inventory + docker/podman socket extraction, still matched by OSV (narrower
  in-image language coverage, but it works with no external binary).
- **Host packages stay pure-Go:** perch's own dpkg/rpm/apk reader is the host
  component source matched by OSV; trivy is for images.
- **Ethos:** pure-Go / minimal-dep remains a hard constraint. OSV matching,
  parsing and version comparison stay dependency-free; trivy is optional and
  external.
- **Severity is a label, never a filter:** a finding is never dropped for want
  of a qualitative severity; derive from CVSS when present, else report
  `unknown`. Always surface fix availability.

## Confirmed findings (with evidence)

All reproduced on this Debian 13 box against a freshly synced Debian OSV export
(222,185 advisories, synced 2026-12-21).

### F1 — `vulndb sync` silently ignores its own flags (root cause of "zero vulns")

`runVulnDB` (`cmd/perch/cmds.go:1236`) calls `fs.Parse(args)` on an argument
list whose first element is the verb (`sync`). Go's `flag` package stops at the
first non-flag token, so **every flag after the verb — `-dir`, `-ecosystems`,
`-force` — is silently ignored.** The documented usage
(`perch vulndb sync -dir DIR -ecosystems LIST`) therefore parses *none* of those
flags and falls back to the defaults: the full three-ecosystem set and the
root-owned default dir `/var/lib/perch/vulndb`.

Evidence — same command, flags after vs. before the verb:

```
$ perch vulndb sync -ecosystems Debian -dir <scratch>     # documented order
syncing OSV ecosystems [Debian, Ubuntu, Alpine] into /var/lib/perch/vulndb …
perch: mkdir /var/lib/perch: permission denied              # flags ignored

$ perch vulndb -dir <scratch> -ecosystems Debian sync      # flags before verb
syncing OSV ecosystems [Debian] into <scratch> …
done: 222185 advisories … (11.6s)                           # honored
```

A non-root user following the documentation gets permission-denied, no index,
and then every `-native` scan reports *"no local vulnerability database"* →
**zero findings**. The matcher itself is never reached. This single bug explains
the reported symptom.

### F2 — trivy image scanning fails via trivy's own vuln DB / `--image-src`

The current trivy path (`internal/deps/vuln.go:143`) runs `trivy image
--scanners vuln …` and, by default, appends `--image-src docker,containerd,podman`.
This depends on trivy's vuln-DB download succeeding and on that arg behaving as
expected across trivy versions. perch's *own* image inventory finds the images
fine (verified: 2 docker images discovered here), so discovery is not the
problem — trivy's vuln-scan invocation is. The SBOM-only redesign (F-arch)
deletes this failure surface: trivy is invoked for packages only.

### F3 — SEMVER ranges are dropped; language ecosystems index empty

`foldDoc` (`internal/deps/osv.go:283`) keeps only `ECOSYSTEM`-typed (or empty)
ranges. Real npm/PyPI/Go advisories use **`SEMVER`** ranges exclusively
(confirmed against the OSV bucket: `npm/GHSA-p6mc-m468-83gw` → all `SEMVER`). So
the native index contains **zero** npm/PyPI/Go entries, and the `-lockfiles`
feature (plus any in-image language component) matches against an empty set. The
SemVer/PEP-440 comparators added earlier are dead code against real data.

### F4 — lossy range model → noise and false positives

`foldDoc` collapses an advisory's events to the *last* `introduced` and *last*
`fixed`, ignoring multiple disjoint ranges, and **ignores `last_affected`
entirely**. An advisory with `introduced` but no `fixed` (won't-fix, or
`last_affected`-bounded) is indexed with `Fixed == ""`, which `Match` treats as
"vulnerable from introduced forever." Evidence: every sampled host finding has
`Fixed: None` (e.g. `CVE-2026-19582 binutils … -> none`), inflating the result
set with unfixed/unbounded advisories.

### F5 — severity derivation is weak

Of 979 host findings, **404 (~41%) were `unknown`**, plus a stray `none` bucket
leaking an un-normalized value. Debian records carry CVSS vectors but
`docSeverity` under-extracts them, and `none`/v4 vectors aren't normalized.

### F6 — whole-archive-into-RAM sync

`SyncOSV` (`internal/deps/osv.go:176`) does `io.ReadAll` on each `all.zip`:
Debian ≈ 90 MB, **npm ≈ 224 MB**, read fully into memory then zip-decoded in
memory. One distro folds in ~12 s here, but npm/PyPI at full size are a real RSS
spike on a small host / Pi. The code comment still says "tens of MB".

### F7 — native image extraction is docker/podman-socket only

`scanNative` only extracts images over the docker/podman socket; containerd/CRI
(Kubernetes) images in the inventory are skipped. The trivy-SBOM path covers
these when trivy is present; the fallback's gap should be documented.

## Task plan (dependency-ordered)

Each track is a self-contained commit with its own tests and a stated
acceptance check.

### V1 — CLI & packaging correctness *(unblocks everything)*
Fix F1. Parse `vulndb` flags regardless of verb position (extract the subcommand
from `args[0]`, then `fs.Parse(args[1:])`). Make the default index dir resolve to
a writable location when the state dir is not writable (or fail with a clear,
actionable error that names the permission problem and the `-vulndb`/`-dir`
override), and ensure `-vuln-scan`'s auto-sync writes somewhere writable and logs
the path. **Acceptance:** `perch vulndb sync -dir X -ecosystems Debian` (documented
order) writes `X`; a non-root default produces a clear error, never a silent
empty DB.

### V2 — OSV range model *(correctness core)*
Fix F3 + F4. Index **both** `SEMVER` and `ECOSYSTEM` ranges (skip only `GIT`);
keep every `introduced`/`fixed` pair as disjoint vulnerable intervals; honor
`last_affected` as an inclusive upper bound; define and apply a policy for
advisories with no upper bound at all. Rework `Match` to evaluate intervals.
**Acceptance:** npm/PyPI/Go indexes are non-empty; a known lodash advisory
matches the right versions and not the fixed ones; a multi-range advisory matches
only its vulnerable windows.

### V3 — severity derivation
Fix F5. Robust CVSS v3/v4 vector parsing → qualitative; normalize `none`; use
`ecosystem_specific`/`database_specific` where present; never emit a raw value.
**Acceptance:** the `unknown` fraction drops materially on the Debian host scan;
no un-normalized severity buckets.

### V4 — trivy SBOM/discovery backend *(the pipeline; depends on V2)*
Implement F-arch. Invoke trivy with vuln scanning **off** to emit an SBOM
(image list + components: ecosystem/name/version), parse it, and match with OSV.
Remove the trivy vuln-scan invocation. Keep pure-Go socket extraction as the
fallback when trivy is absent. **Acceptance:** with trivy installed, running
docker images are discovered and their components produce OSV findings; without
trivy, the docker/podman fallback still works.

### V5 — low-memory sync *(independent)*
Fix F6. Stream each `all.zip` to a temp file and iterate entries without reading
the whole archive into RAM; bound per-ecosystem size; keep the sha256 + regression
provenance. **Acceptance:** npm sync peak RSS is bounded; large ecosystems don't
balloon memory.

### V6 — language ecosystems first-class *(depends on V2)*
Prove npm/PyPI/Go end-to-end against **real** advisories (not a synthetic index):
default sync set, `-lockfiles` wiring, and in-image language components from V4.
**Acceptance:** a known-vulnerable lockfile yields the expected CVE/GHSA.

### V7 — UX & reporting *(last)*
Dedup across backends by (id, pkg, target); clear "no DB / run sync" guidance;
surface fixed-version and `unknown` honestly in JSON and the GUI; accurate
counts. Update README + remove the stale "tens of MB" comment.

## Non-goals

- No new runtime dependency for matching/parsing (ethos). Trivy stays optional.
- Not reimplementing trivy's SBOM extraction in Go — the pure-Go fallback stays
  intentionally narrower (host + docker/podman OS packages).
- No network calls on the scan path; only `vulndb sync` touches the network.

## Open residuals (tracked, not blocking)

- OSV exports are unsigned upstream; provenance remains the sha256 + regression
  guard (unchanged).
- Full language-ecosystem sync at scale (npm 224 MB) still needs a live
  round-trip once V5 lands.
