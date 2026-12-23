# Writing YAML detections

perch loads detection rules from YAML files and runs them next to the built-in Go rules. The format is close to [Sigma](https://sigmahq.io). You write named **selections** of field matchers and combine them with a boolean **condition**.

```sh
sudo perch -rules rules/                 # files and/or directories, comma separated
sudo perch -rules rules/ -no-builtin     # only your YAML rules
perch -rules rules/ -validate            # check rules without loading BPF (no root)
perch -list-fields exec                  # fields available for an event type
perch -rules rules/ -list-rules          # everything that would run, with source file
```

Directories are searched recursively for `*.yml` / `*.yaml`. One file can hold several rules separated by `---`. If any rule is invalid, perch refuses to start and lists every error with its file, rule and line. Unknown keys such as a misspelt `severty:` are errors too.

## Anatomy of a rule

```yaml
id: SUDO_SHELL_ESCAPE                 # required, unique, letters/digits/_ . -
name: Root shell spawned from a pager or editor
description: what it means when this fires   # shown with the alert in the console
severity: high                        # info|low|medium (default)|high|critical
mitre: [T1548.003]
enabled: true                         # set false to keep a rule on disk but off
event: exec                           # exec|exit|fork|net|dns|file|syscall|security|any

detection:
  root_shell:                         # a selection: every key must match (AND)
    euid: 0
    name: [sh, bash, zsh]             # a list means any value (OR)
  escape_parent:
    parent.name: [vim, less, man, find]
  launched_by_sudo:
    ancestors.name: sudo              # list fields match if any element matches
  condition: root_shell and escape_parent and launched_by_sudo

message: "root shell via {parent.name}: {parent.cmdline}"   # {field} placeholders
dedup_key: "{pid}"                    # optional; repeats with the same key are suppressed (-dedup)
```

### Selections

- **Mapping:** every `field: value` pair must match (AND).
- **List of mappings:** any one mapping must match (OR).

  ```yaml
  interactive:
    - argc: 1
    - args: [-i, --login]
  ```
- **List of values:** any value may match. Add `|all` to require every value.

### Field modifiers

You can chain modifiers onto a field name: `field|op|flag|flag`.

| modifier | meaning |
|---|---|
| *(none)* / `eq` | equality: numbers compare numerically, booleans as booleans, `null` matches a missing or empty field |
| `contains`, `startswith`, `endswith` | substring tests |
| `re` | Go regular expression (RE2), unanchored, so use `^…$` to anchor |
| `cidr` | IP address in a prefix, e.g. `dst\|cidr: [10.0.0.0/8, "fd00::/8"]` |
| `gt`, `gte`, `lt`, `lte` | numeric comparison |
| `exists` | `true` / `false`: field present and non-empty |
| `anybits`, `allbits` | numeric bit tests, e.g. `arg2\|anybits: 0o6000` (setuid/setgid bit in a chmod mode) |
| `all` | every listed value must match (default: any) |
| `i` / `nocase` | case-insensitive |

### Condition

```
selection
a and b
a and not (b or c)
1 of sel_*        # any selection whose name matches the glob
all of sel_*
1 of them         # any selection
```

Precedence is `not` > `and` > `or`. If a rule has a single selection, you can leave out `condition`.

### Thresholds (aggregation)

With a `threshold`, a rule fires only when its condition has matched `count` times within `window`, per `group_by` key. Add `distinct` to count distinct values of that field instead of matches. It fires once per window per key, and `{count}` is available in the message.

```yaml
threshold:
  count: 10
  window: 60s
  group_by: [pid]
  distinct: dst
```

### Telemetry a rule needs

The kernel only sends some data to userspace on request. A rule declares what it needs, and perch configures the kernel side at startup:

```yaml
syscalls: [userfaultfd, process_vm_writev]   # for event: syscall rules
paths:                                       # for event: file rules
  - prefix: /root/.aws/                      # report any open
  - prefix: /etc/docker/
    write_only: true                         # only write/create/truncate opens
```

A prefix may contain shell globs (`/home/*/.config/autostart/`). Globs are expanded against the file system at startup, because the kernel filter matches literal prefixes only.

**A `file` rule with `paths` only sees events under its own paths.** The kernel filter is shared by every rule, so without this scoping a rule that only says `write: true` would also fire for files that other rules asked for. A prefix marked `write_only` admits only modifying events.

Without these, `syscall` and `file` rules only see the built-in watch list. That list covers ptrace, module loads, `memfd_create`, the setuid family and `bpf`, plus files like shadow, sudoers, cron, systemd, `ld.so.preload` and `.ssh`. Keep watched syscalls rare. Each call of a watched syscall crosses into userspace.

## Fields

Every event type has these:

| field | type | notes |
|---|---|---|
| `event` | string | exec, exit, fork, net, dns, file, syscall, security, enforce |
| `pid` `tid` `ppid` `uid` `euid` `cgroup_id` | int | uid = real uid, euid = effective uid |
| `container_id` `container_name` `container_image` | string | absent on the host; name and image only if the engine could be asked |
| `comm` | string | kernel task name (15 chars) |
| `user` `parent.user` | string | user name for uid (from `/etc/passwd`) |
| `cwd` | string | working directory, read from `/proc` when first needed |
| `exe` `name` `cmdline` `args` `argc` | string/list/int | process image; `name` = basename of exe |
| `parent.pid` `parent.uid` `parent.euid` `parent.comm` `parent.exe` `parent.name` `parent.cmdline` `parent.args` | | |
| `ancestors.name` `ancestors.exe` `ancestors.cmdline` | list | up to 16 ancestors; matches if any ancestor matches |

Per event type:

| event | fields |
|---|---|
| `exec` | `filename`, `args_truncated`, `argv0`–`argv9`, `prev.exe` `prev.name` `prev.cmdline` (the image that called execve) |
| `exit` | `exit_code`, `signal` (non-zero if killed by a signal, e.g. 11 = SIGSEGV) |
| `fork` | common fields only (the child; `ppid` is the forking process) |
| `net` | `dir` (connect, accept, listen, udp_send), `initiated` (bool: connect or udp_send), `protocol` (tcp, udp), `src` `src_port` `dst` `dst_port`, `dst_loopback` `dst_private` `src_loopback` (bool) |
| `dns` | `query` (lower case, without the final dot), `record_type` (A, AAAA, TXT, …; `A+AAAA` for `getaddrinfo`), `answer` (list), `status` (NOERROR, NXDOMAIN, SERVFAIL, REFUSED, … or NOANSWER), `server`, `protocol` (udp, tcp, getaddrinfo), `program` (process name; `comm` is the thread), `asked_by` (set if a local DNS service passes on a question). Sent once the answer is there. The same lookup by one process is reported once a minute, so counts are of different lookups |
| `file` | `path`, `path2` (rename/link destination, symlink target), `op` (open, unlink, rename, link, symlink, chmod, chown, utimes, truncate, mknod, setxattr; ACLs count as setxattr), `syscall`, `flags` (open flags, int), `mode` (chmod/creat mode, int), `write` (bool: any modification, or an open for write/create/truncate) |
| `syscall` | `syscall` (name), `nr`, `arg0`–`arg5` (raw integers), `str` (first string argument, where captured, e.g. the source of a `mount`), `ret` `status` `success` (see below), `module` (kernel module being loaded or unloaded: its name, or else its file), `module_file` (file given to `finit_module`), `bpf_type` `bpf_name` (for `bpf`: type and name of the program or map; for a pin, its path is the name) |
| `security` | `op` and `syscall` (the call it happened in), and per `op`:<br>`process_access` (full access to another process): `target` (pid), `target_comm`<br>`device_open` (disk or physical memory): `object` (path), `device` (major:minor), `disk` `write` (bool), `flags`<br>`raw_socket`: `family` (packet, inet, inet6), `sock_type`, `protocol`<br>`socket_access` (container runtime socket): `object` (path)<br>`userns_create`: nothing more |
| `enforce` | `action` (deny_exec, deny_mmap, deny_open, deny_signal, deny_ptrace, deny_write), `object` (file name), `ino`, `target` (pid for signals/ptrace) |

`file` and `syscall` events also have the result of the call: `ret` (int, `-errno` on failure), `success` (bool) and `status` (text such as `failed: EPERM (operation not permitted)`). `ret` and `success` are absent if the call had not returned after 250 ms. `file` events have `nr` too. One call can give two `file` events, with the path the caller passed and the one it led to, if both are sensitive.

On a `listen` event the bound address is in `src` / `src_port`.

## Sigma rules

`-sigma DIR` imports [Sigma](https://github.com/SigmaHQ/sigma) rules, for example the `rules/linux` tree of SigmaHQ. The repo also ships a small example set in `sigma/` (`perch ... -sigma sigma`). Rules that perch cannot observe are skipped and listed by `-validate`, along with the reason.

Sigma rules are kept in their own directory, not under `rules/`, because `-rules` parses every `*.yml`/`*.yaml` it finds as native rules.

| Sigma log source | perch event | notable field mappings |
|---|---|---|
| `category: process_creation` | exec | `Image`→exe, `CommandLine`→cmdline, `ParentImage`→parent.exe, `User`→user, `CurrentDirectory`→cwd, `LogonId`→uid (what Sysmon for Linux reports) |
| `category: network_connection` | net | `DestinationIp`→dst, `DestinationPort`→dst_port, `Initiated`→initiated, `DestinationHostname`→dst_host |
| `category: file_event` / `file_create` / `file_change` | file (writes) | `TargetFilename`→path |
| `category: file_delete` / `file_rename` | file (op unlink / rename) | `TargetFilename`→path |
| `service: auditd`, `type: EXECVE` | exec | `a0`…`a9`→argv0…argv9 |
| `service: auditd`, `type: PATH` | file | `name`→paths, `nametype`→nametype |
| `service: auditd`, `type: SYSCALL` | syscall; exec for `execve` or when no syscall is named | `SYSCALL`→syscall, `a0`…`a3`→arg0_hex…arg3_hex (auditd logs them in hex) |

An auditd rule may offer alternatives over several record types; each selection is checked against its own event. If one alternative uses a record perch has no event for (`TTY`, `ADD_USER`, …), the rest of the rule still works and the rule is marked **partial** in `-validate` and on the Signatures tab. Two approximations: `nametype: CREATE` also matches an open with `O_CREAT` of a file that already exists, and `execve` includes `execveat`. Audit rule keys (`key`) are local configuration, except `network_connect_4` / `network_connect_6` from the common [Neo23x0 audit.rules](https://github.com/Neo23x0/auditd), which match outbound IPv4 / IPv6 connects.

`dst_host` holds the names the destination address was resolved from. perch learns them by reading the DNS replies the host receives. It cannot see names a program resolves over DNS-over-HTTPS/TLS or TCP, names resolved before perch started, or connections made straight to an IP address. An address shared by several names carries all of them.

The categories `dns` and `dns_query` match `dns` events. Rules of category `dns` are also loaded if they name no product.

Supported: modifiers `contains startswith endswith re (i/m/s) cidr base64 base64offset windash gt gte lt lte exists all cased`, the `*` and `?` wildcards, keyword lists, and the full condition grammar. Matching is case-insensitive, as in Sigma. `attack.tNNNN` tags become MITRE ids, and the level becomes the severity. File rules ask for their path prefixes automatically, and syscall rules for their syscalls (except very frequent ones such as `execve`). Rule ids are `SIGMA-<uuid>`.

Flags: `-sigma-min-severity` (default low), `-sigma-all-statuses` (also deprecated/unsupported rules).

## ATT&CK coverage

`perch mitre -rules rules [-sigma …]` prints the techniques covered by the loaded rules, one block per tactic, against all techniques that ATT&CK lists for Linux and containers: `[x]` has a rule, `[-]` cannot be seen from the host (with the reason), `[ ]` is a gap. `-gaps` lists only those without a rule. `-layer coverage.json` writes an [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer. Unknown or non-Linux technique ids are reported, which catches typos. Ids that ATT&CK has replaced are translated.

The catalog, `internal/mitre/catalog_gen.go`, is generated from the ATT&CK data: `cd internal/mitre && go run gen.go enterprise-attack.json`. After an update, `TestCatalogIsDecided` fails for each new technique until it has a rule or a reason in `internal/mitre/unseen.go`.

YARA rules can name techniques too (`mitre = "T1110.001,T1110.003"`); their alerts carry them, but the report does not count them.

## Examples

`rules/` contains working examples for every event type, including thresholds and rules that request extra telemetry. `./scripts/simulate.sh yaml` triggers most of them harmlessly.

## When to write Go instead

YAML handles stateless matching and count/distinct thresholds over one kind of event. Write a Go rule in `internal/detect/rules.go` when you need any of these:
- correlation across event types (for example, connect then exec)
- reading `/proc` at alert time
- custom state
