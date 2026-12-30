<p align="center"><img src="internal/timeline/web/logo.svg" width="280" alt="perch logo: a robotic parrot with glowing red eyes on a wooden T"></p>

# perch

perch is a security monitor for a single Linux computer. It watches what programs do from inside the kernel, raises an alert when something looks like an attack, and keeps a searchable record so you can find out what happened. If you want, it also stops the program.

It is a small, self-contained EDR (endpoint detection and response): one program, with its own database and web console. It needs no server, account or cloud service.

- [What it does](#what-it-does)
- [Goals](#goals)
- [Features](#features)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Limits](#limits)
- [Documentation](#documentation)

## What it does

Suppose a flaw in your web server lets someone run commands on it. The server starts a shell, the shell downloads a file to `/tmp` and runs it, and that program connects to a server abroad every minute. No single step has to look like known malware, and log files may show none of it.

perch sees each step as it happens:

1. **Record.** Program starts, connections, DNS lookups, access to sensitive files and risky system calls are saved with the process and container they belong to.
2. **Detect.** The shell started by a web server, the program run from `/tmp` and the evenly timed connections each match a rule. The downloaded file is also checked against signatures.
3. **Explain.** Each alert says in plain words what it means, shows the chain of programs that led to it, names the MITRE ATT&CK technique and suggests what to check next.
4. **Respond**, if you turned it on. perch kills the program, moves the file to quarantine or blocks it from running again.

## Goals

- **Show behaviour, not only known malware.** Names and checksums are easy to change; what an attack has to do is not.
- **Be understandable.** Every alert can be traced to a rule you can read, and is explained for people who are not security experts. Nothing is decided by a model that cannot give its reason.
- **Keep your data on your computer.** Recordings stay in a local database. perch goes online to download signatures, threat intelligence and vulnerability data. It sends out its own data only if you set it up: a heartbeat to another machine covers perch's state, not your activity, and a [network of your devices](docs/reference.md#network-of-devices) sends alerts and incidents to your main device.
- **Do no harm.** Detecting is the default. Killing, quarantining and blocking are off until you ask for them.
- **Be hard to switch off quietly.** An attacker with full control of the kernel can defeat any monitor on the same machine. perch tries to make that difficult, and to make sure it is noticed.
- **Stay light and self-contained.** Filtering happens in the kernel, so only relevant events reach the program. The console shows what perch itself costs.

perch is not a manager for many machines, a firewall or a replacement for updates and backups.

## Features

**Detection**

- Built-in rules for reverse shells, privilege escalation, process injection, credential theft, persistence, beacons, port scans and more
- A [rule pack for MITRE ATT&CK](rules/README.md), your own [rules in YAML](RULES.md), and imported [Sigma](https://sigmahq.io) rules
- A scan of every program that is started: YARA, ClamAV signatures (updated automatically), comparison with the package database, packed or padded files
- The same signatures for files written to web folders, the folders of web applications and startup locations, such as web shells and scheduled jobs
- A search for the same signatures in code that programs have only in memory (can be turned off)
- Threat intelligence from AlienVault OTX, STIX, MISP and plain lists
- Learned baselines: an alert when a program starts something, or uses a port, that it never did before
- Checks of the whole computer: hidden processes and kernel modules, new USB devices, a changed router, DNS tunnels
- Memory across restarts, so slow attacks are found even if the computer is switched off every night

**Investigation**

- A web console with a searchable timeline of every event, alert and response
- Incidents, which combine alerts of all kinds into a story if they share programs, files, servers, a container or the moment
- A network of your devices: one main device shows the alerts and incidents of all, over an encrypted connection
- Views of processes, connections, contacted hosts, DNS lookups and trends
- A list of all applications that bind sockets, from where they can be reached, and their folders. perch asks about those it is not sure of, and you can [add others in YAML](docs/reference.md#add-an-application)
- An inventory of packages and container images, with their known vulnerabilities
- Optionally, the browsing history of the computer's users

**Control**

- Exclusions for false alarms, for one alert or several at once, with suggestions. Excluded alerts are still recorded
- Response: kill, quarantine (with restore) and block in the kernel
- Protection of perch's own process, program and rules against tampering
- Awareness of containers (Docker, Podman, containerd, CRI), including rootless Docker and Podman
- Output as text or JSON, for scripts and log collectors
- `perch-beacon`, a small separate program that raises an alarm elsewhere when a machine goes silent

## Quick start

You need Linux 5.8 or later on x86_64, with BTF (the file `/sys/kernel/btf/vmlinux` exists; most distributions have it), and root to run it. On Debian or Ubuntu:

```sh
sudo apt install golang clang llvm libbpf-dev bpftool libyara-dev pkg-config   # Go 1.25 or later
make vmlinux build
make install     # asks for your password, installs perch as a service and starts it
```

Then open <https://perch.local:7117> on the same computer and sign in with your system password. perch makes its own certificate and adds it to the trust store of the system. Browsers on Linux have a list of their own and warn until you [add it there once](docs/reference.md#timeline-and-web-gui).

This creates `/etc/perch/perch.yml` with recommended settings. **They include reading the browsing history of the computer's users.** If you don't want that, install with `sudo scripts/install.sh --no-start`, set `browser: false` in that file, and then run `sudo systemctl start perch`.

perch now starts with the computer. `sudo systemctl stop perch` stops it until the next start, `sudo systemctl disable --now perch` for good, and `journalctl -u perch` shows its messages. To upgrade, run `make build install` again. Without systemd, start it yourself with `sudo perch`.

To try it without installing, with alerts in the terminal:

```sh
sudo ./bin/perch run -config '' -rules rules    # in one terminal
./scripts/simulate.sh                           # in another: harmless imitations of attacks
```

`perch doctor` checks whether your kernel offers everything perch can use.

## How it works

An event takes this path:

1. **Kernel sensors.** Small eBPF programs run when a process starts or ends, a connection opens, a DNS message passes, or a file or system call of interest is used. They filter on the spot. For example, every system call is counted, but only a short list is reported one by one, and files are reported only under sensitive paths.
2. **Transfer.** What remains goes to the perch program through a ring buffer, a fast queue shared by kernel and program. From there they wait in memory until perch gets to them, so a burst, such as when the computer boots or wakes up, only delays them. If the ring buffer ever overflows, perch reports the gap.
3. **Context.** perch adds what the kernel event lacks: the parent processes, the container, and the names an address was looked up by.
4. **Recording.** The event is written to the timeline.
5. **Rules.** Built-in, YAML, Sigma, threat intelligence and baseline rules all look at the event. Some match it alone; others count or compare over time. The YAML and Sigma rules, which are by far the most, are compared on several processor cores at once, but results are counted and reported in the order of the events.
6. **Scan.** If a program was started, its file is scanned in the background. So are files written to web folders and startup locations. The result can raise alerts too.
7. **Alert.** Repeats within a minute are dropped. An alert that matches an exclusion is recorded and marked, and goes no further.
8. **Response.** If enabled, perch acts on what is left. Blocking is done by a second set of eBPF programs, which make the kernel itself refuse to run the file.

Some attacks leave no single event, so perch also looks at the state of the computer at intervals: every few seconds for USB devices and the network, and up to a minute apart for processes, kernel modules and its own files.

## Architecture

```
 KERNEL
 ┌─────────────────────────────────────┐   ┌─────────────────────────────────┐
 │ Sensors             perch.bpf.c     │   │ Enforcement   enforce.bpf.c     │
 │ processes, system calls, files,     │   │ refuse to run blocked files,    │
 │ network, DNS, kernel modules        │   │ protect perch itself            │
 └──────────────────┬──────────────────┘   └───────▲─────────────────┬───────┘
                    │ events                       │ files to block  │ refusals
 ═══════════════════╪══════════════════════════════╪═════════════════╪════════
 PERCH (one Go program, runs as root)              │                 │
                    │ ◀────────────────────────────┼─────────────────┘
                    ▼                              │
 ┌─────────────────────────────────────┐           │
 │ Decode and add context              │           │
 │ probe, proc, container, dnsnames    │           │
 └────────┬───────────────────┬────────┘           │
          ▼                   ▼                    │
 ┌─────────────────┐  ┌─────────────────┐          │
 │ Rules           │  │ File scanner    │          │
 │ detect, rules,  │  │ scan, clamav,   │          │
 │ intel, behavior │  │ intel           │          │
 └────────┬────────┘  └───────┬─────────┘          │
          │                   │  ┌───────────────┐ │
          │                   │  │ Regular checks│ │
          │                   │  │ integrity,    │ │
          │                   │  │ hostwatch     │ │
          │                   │  └───────┬───────┘ │
          ▼                   ▼          ▼         │
 ┌─────────────────────────────────────────────┐   │
 │ Alerts: drop repeats, apply exclusions      │   │
 │ detect, exclude                             │   │
 └────────┬───────────────────────────┬────────┘   │
          ▼                           ▼            │
 ┌─────────────────┐         ┌─────────────────┐   │
 │ Timeline        │         │ Response        │───┘
 │ timeline, store │         │ kill, quarantine│
 │ (SQLite)        │         │ block           │
 └────────┬────────┘         └─────────────────┘
          ▼
 Web console, on this computer only
```

Events also go to the timeline directly, whether or not a rule matches. The names in the boxes are packages in `internal/`.

| part | where | task |
|---|---|---|
| Sensors | `bpf/perch.bpf.c`, `internal/probe` | observe in the kernel, filter, hand over events |
| Context | `internal/proc`, `container`, `dnsnames` | who started whom, in which container, talking to which name |
| Rules | `internal/detect`, `rules`, `intel`, `behavior` | decide what is suspicious |
| Scanner | `internal/scan`, `clamav` | examine the files of started programs |
| Regular checks | `internal/integrity`, `hostwatch` | find what no event shows, and guard perch itself |
| Response | `internal/response`, `bpf/enforce.bpf.c` | kill, quarantine, block |
| Recording | `internal/timeline`, `store`, `state` | keep events, alerts and the memory of detections |
| Inventory | `internal/deps`, `netmon`, `browser` | packages, vulnerabilities, contacted hosts, browsing history |
| Console | `internal/timeline` (with `web/`), `localauth` | show it all, after a sign-in |
| Command line | `cmd/perch` | start everything and connect the parts (`run.go`) |

The choices that shape it:

- **eBPF instead of a kernel module.** The kernel checks these programs before it runs them, and one build works on different kernels.
- **Security hooks of the kernel (LSM) first.** They see the file that was really opened, whatever link or relative path led there. Where a kernel lacks them, perch uses other hooks.
- **Rules as text files.** You can read, change and test them without building perch.
- **Everything in one process.** There is nothing else to install or connect, and the database is a file.

On disk, the settings are in `/etc/perch/perch.yml`. Everything else is in `/var/lib/perch`: rules, signatures, exclusions, quarantine and the database.

## Limits

- **An attacker with root** can still get around perch, for example with a kernel exploit or by booting something else. [Heartbeats to another machine](docs/reference.md#design-notes--limitations) reveal that it went silent.
- **Encrypted content is not read.** perch sees who talks to whom, not what is said, and it cannot see names looked up over encrypted DNS.
- **Rules can be wrong.** Expect false alarms in the first days, and use exclusions for what you recognise. Covering an ATT&CK technique means at least one common way of using it is detected, not every way.
- **Blocking needs the BPF LSM**, which some distributions do not turn on. Without it, perch kills a blocked program right after it starts.
- **x86_64 only.** `perch-beacon` also runs on ARM boards such as the Raspberry Pi.

## Documentation

| | |
|---|---|
| [docs/reference.md](docs/reference.md) | every command, setting and built-in detection, the console in detail, design notes |
| [rules/README.md](rules/README.md) | the shipped rules: how to use, tune and add them |
| [RULES.md](RULES.md) | the rule language |
| [SECURITY-TESTING.md](SECURITY-TESTING.md) | attacks tried against perch, and what was fixed |
| [docs/network-plan.md](docs/network-plan.md) | the network of devices: what works, what comes next, and its limits |
| [docs/kernel-module.md](docs/kernel-module.md) | whether a kernel module would help against rootkits |

To work on perch, start with the [map of the source code](docs/reference.md#layout) and [how to add a rule](docs/reference.md#adding-a-rule). `make test` runs the tests.
