# Would a kernel module make perch harder to beat?

An evaluation from 2026-12-25. Nothing described here as a step is built yet.

**Short answer.** It is possible, but it should not come first. A module runs
with the same rights as a ring-0 rootkit, so it cannot win against one that is
already loaded. What helps most is to keep the rootkit out of the kernel, and to
make perch's kernel part outlive its process. Linux offers both without a module
of our own. After that, a small optional module adds a few checks that eBPF
cannot make.

## The weak spot today

perch attaches its eBPF programs from its own process and pins none of them. When
that process ends, for whatever reason, the kernel removes the sensors, the
blocklist and the self-protection with it. `-protect` refuses signals from other
processes, but not a crash, the kernel's out-of-memory killer, or a stop through
init, which is trusted.

Module loads are detected (`KERNEL_MODULE_LOADED_SYSCALL`), but not prevented.

## What was asked for, and what can do it

| wish | without a module | what a module adds |
|---|---|---|
| Survive the end of perch | Pin the eBPF links in bpffs: blocking and protection stay active. A service manager restarts perch | Can refuse to be unloaded. Another module can still undo that |
| Kill a process | Exists. A pinned program could also do it with `bpf_send_signal` | Nothing important |
| Quarantine | Exists. Blocking is already done in the kernel; moving files belongs in user space | Nothing; writing files from a module is bad practice |
| Shut down the host | perch can ask for it while it runs. A watchdog device (hardware or `softdog`) resets the host when perch stops answering | Immediate reboot or panic from the kernel, also when user space is blocked |
| Keep other modules out | eBPF LSM hooks `kernel_load_data` and `kernel_read_file` can refuse them; `kernel.modules_disabled=1` refuses all until the next boot; signed modules with lockdown | Nothing |
| Find hidden processes and modules | eBPF iterators and kernel reads bypass a hooked `/proc` | Can also scan module memory for modules missing from every list |
| Find a patched kernel | eBPF can read the kernel's code and tables and compare them with a baseline | Processor registers (system call entry, write protection, interrupt table), which eBPF cannot read |

So only two things truly need a module: **processor registers** and **scanning
module memory**. A forced reboot from the kernel is the third, if a watchdog is
not enough.

## What a module costs

- **It can crash the computer.** The kernel verifies eBPF programs before running
  them. A mistake in a module is a panic or a security hole in ring 0. That
  conflicts with the goal "do no harm".
- **It has to be built for every kernel.** That means DKMS, kernel headers and a
  compiler on each machine, and repairs when kernel internals change. perch is one
  file today.
- **Secure Boot** refuses it unless the user enrols a signing key. If the key is
  kept on the same machine, an attacker with root can sign a rootkit with it.
- **It taints the kernel**, which perch itself reports as `KERNEL_TAINTED`.
- **Licence.** Many kernel functions are only available to GPL-compatible modules.
  The repository has no licence file, so this has to be decided first.
- **Not everywhere.** Where modules are disabled or only the vendor's are allowed,
  which is the safer setup, it cannot load. perch must work without it.

## Fighting back without hurting the user

Shutting down on an alert is a weapon an attacker can aim: whoever can trigger the
alert can switch the computer off. It also destroys the evidence in memory.
Therefore:

- Off by default, and only for findings with no harmless explanation, such as
  changed kernel code. Never for a rule match.
- Ask for two independent findings, and first save the finding to disk and send it
  with the heartbeat.
- In order: report, refuse new modules, cut the network, and only then shut down.
- At most one forced restart, then start without this feature. Otherwise a false
  alarm becomes a boot loop.

## Recommended steps

1. **Keep the kernel closed.** Refuse module loads by the eBPF LSM, except signed
   ones or those from an allowlist. Offer `kernel.modules_disabled=1` once the
   computer has started. `perch doctor` reports Secure Boot, lockdown and module
   signing. *Largest gain, since it acts before the attacker is in ring 0.*
2. **Outlive the process.** Pin the enforcement programs, protect the pins, and
   take them over at the next start. `perch stop` has to remove them, and there
   must be a way out if perch no longer starts. Add optional watchdog support to
   the systemd unit, which already restarts perch after a crash or a kill.
3. **Look past `/proc`.** Compare processes and modules using eBPF iterators, and
   check kernel code and hooks against a baseline. Kernel features that patch code
   while running (ftrace, static keys, live patches) need care to avoid false
   alarms.
4. **Then decide on `perch-guard.ko`.** Optional, small and read-only by default:
   check processor registers, scan module memory, expect a sign of life from perch.
   It takes no commands other than that sign of life, and reboots only if that was
   configured when it was loaded.

Whatever is built, an attacker who gets into the kernel can switch it off,
including the module. Only something outside the computer notices reliably: the
heartbeat with `perch-beacon`, best with TPM quotes ([ring-0 hardening](r0-hardening.md),
tracks A and B). Turning that on costs nothing new.

## What was checked

- In the code: no eBPF object is pinned, and module loads are only reported.
- On Linux 7.0: the hooks `kernel_read_file`, `kernel_load_data`, `bpf_prog_load`,
  `sb_umount` and `inode_unlink` exist for the eBPF LSM.
- Not tried: refusing a module load, pinning, reading kernel code from eBPF, and a
  watchdog. Each step should begin with a small experiment.
- Kernels without the eBPF LSM, which some distributions leave off, get nothing
  from steps 1 and 2 except `modules_disabled`, the systemd unit and the watchdog.
