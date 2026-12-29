# More detections: plan

Status: **in progress** (see the table). Agreed: 2026-12-29.

## Goal

Catch attacks on this computer that perch misses today. Every addition names an
attack that is missed now; the number of rules or ATT&CK techniques is no goal.

New rules stay silent during normal use. A rule of severity `high` or above must
not match clean system files or `TestEverydayCommands`. Broad rules are `low` or
off.

## Steps

Each comes with tests, a harmless imitation in `scripts/simulate.sh`,
documentation and its own commit.

| | step | status |
|---|---|---|
| 1 | Scan files written to startup locations and web folders | done |
| 2 | Applications page and parser | done |
| – | Incidents: alerts that belong together, combined (asked for on 2026-12-29) | done |
| 3 | YARA rules of Elastic and signature-base, with updates | open |
| 4 | YAML sequences, with the web break-in and foothold chains | open |
| 5 | File age and "host contacted before", with the dropper and theft chains | open |
| 6 | Kernel hook for libraries loaded from unusual places | open |
| 7 | Our own YARA rules where the others are thin | open |

### 1. Written files

- Startup locations (cron, systemd, shell profiles, …) and web folders. All
  files, not only those with the extension of a script.
- A queue of their own, so that a deployment of thousands of files never delays
  the scan of a program that was started. A file is scanned once it was left
  alone for 2 seconds. An overflow is reported.
- Not `/tmp` and downloads: noisy, and scanned anyway when they are run.

### 2. Applications

- A console page that lists everything that accepts network connections, with
  its folders. Sources: working folder and script of the program, its systemd
  unit, site folders in the configuration of nginx, Apache and Caddy, and
  folders mounted into containers.
- **Applications are described in YAML files**, so that support for another one
  needs no Go: how to recognise it, and where its folders are named.
- perch asks for a review only when the answer changes what it does: the folder
  is unknown or too broad, several applications share it, it is unclear whether
  it holds code or data, or a known application uses a new folder or port. The
  answers are ready-made, with the best guess selected.
- Until there is an answer the best guess applies, but a home folder, `/` or a
  system folder is never watched as a whole. The page shows what is watched,
  partly watched and not watched.
- Dependency folders (`node_modules`, `venv`, `.git`) are skipped here.
- The answers are used for detection too: a program marked as a web application
  counts as a server in the rules, whatever its name is.
- Vulnerabilities for each application come later.

As built: containers are watched by the path inside them, which also covers
folders that are not mounted from the host. The systemd unit only gives an
application its name, since its folder is the working folder of the process.
Applications that share a folder get a note, not a question, because the answer
would change nothing.

### 3. Rules of others

- Elastic's Linux and multi-system rules (Elastic License 2.0), and the Linux
  and web shell files of signature-base (DRL 1.1, a few rules differ). Each can
  be turned off. Not YARA Forge: hardly any of its rules are about Linux.
- The user starts the first download, as for ClamAV; perch then updates daily.
  The repository contains none of these rules. A new set that does not compile
  or shrank sharply is refused, and the old one stays.
- Alerts are `medium` at most (a setting can raise that), name author, source and
  licence, and never cause a response by themselves.

### 4. Sequences

- In YAML, extended as detections need it.
- Incidents (`internal/incident`) already link alerts through processes,
  files, servers and containers, without an order. Sequences look for a known pattern instead, and can
  use the same links. The alert of a sequence is a signal like any other.
- A step is an event or an alert of another rule, YARA matches included.
  **Excluded alerts count too.** Sequences have exclusions of their own, which
  can match the values of any step and are created from the alert.
- Steps are linked through the process and its parents: `php > bash > program in
  /tmp`. Linking stops at systemd, the first process of a container, login
  sessions, the desktop and terminals. A rule can link by a shared value instead.
- In order, within 10 minutes unless the rule says otherwise. Longer ones
  survive a restart.
- First chains: **web break-in** (a server writes a script or starts a shell,
  which then connects out or reads credentials) and **foothold** (a program from
  a temporary or hidden folder sets up persistence). One `high` alert lists the
  steps; the single alerts stay on the timeline.

### 5. New fields

- **Age of the program's file**, instead of reporting every new file in `/tmp`.
  The alert states when the file was created. Age alone never alerts.
  Chain: a download tool ran, a file minutes old was started nearby, it
  connected out.
- **Whether this program contacted this host before**, by name or else by
  address. Remembered for 30 days, trusted after a learning period, not for
  browsers. Chain: SSH keys, browser passwords or cloud credentials are read,
  then data goes to a new host.

### 6. Libraries

A hook for executable mappings of files outside the system library folders, once
for each file. It stays only if its measured cost is acceptable.

### 7. Our own YARA rules

Tried against the rules of step 3 first, and dropped if those cover it: startup
entries that download and run code; web shells in PHP, Python (Flask, Django,
FastAPI), JavaScript (Node, Express), Java (JSP), Ruby, Perl and ASP.NET; scripts
that steal credentials; malicious install scripts of npm and pip. The two
`PERCH_Generic_*` rules become `low`: they matched 6 of 3,553 clean files, while
Elastic's 958 rules matched none.
