package detect

import "strings"

// Describe explains the alert of a built-in rule to people who do not know its
// ID: what was seen, why it matters and when it is harmless. It returns "" for
// other rules, which bring their own description.
func Describe(id string) string {
	if m, _, ok := strings.Cut(id, ":"); ok { // YARA_MATCH:<rule>
		id = m
	}
	return descriptions[id]
}

var descriptions = map[string]string{
	"REVERSE_SHELL":                 "A shell is running whose input and output go to the network instead of a terminal. Someone on another machine can type commands here. This is one of the clearest signs of a break-in. Harmless cases are rare, for example some remote administration tools.",
	"SHELL_NETWORK":                 "A shell made a network connection by itself, or a connected program turned into a shell. Shells normally leave networking to other programs, so this often gives someone elsewhere control. A few scripts use this feature of bash for simple connection tests.",
	"SERVER_SPAWNED_SHELL":          "A web server, database or similar service started a shell. This often means that an attacker is running commands through a security hole in a website or application. Some applications start a shell on purpose, for example to call a tool.",
	"SUSPICIOUS_CMDLINE":            "A command contains a pattern that is typical of attacks, such as running a download straight away, opening a reverse shell or deleting logs. The alert text says which pattern was found. Install instructions of the form \"curl ... | sh\" match too.",
	"EXEC_FROM_TMP":                 "A program was run from a temporary folder. Every user can write there, so malware is often dropped and started in these places. Installers, build tools and AppImages do it too.",
	"FILELESS_EXEC":                 "A program was run from memory or from a file that is already deleted, so there is nothing on disk to examine. Malware does this to avoid being found. A few legitimate programs, such as runc and some launchers, use the same technique.",
	"PRIVESC_EXEC":                  "A program started by a normal user runs as root, and it is not one of the tools that are meant to do this, like sudo. Someone may have found a way to become root. Extra programs with the setuid bit cause it too.",
	"PRIVESC_KERNEL":                "A running process of a normal user suddenly became root without starting a program that grants it. Normally that is impossible, so a kernel exploit is likely. Treat the machine as compromised until you know better.",
	"SETUID_ROOT_ATTEMPT":           "A program of a normal user asked to become root. The kernel refuses this unless the program has special rights; the result is shown with the alert. Some programs just try it at start-up, exploits do it at the end.",
	"PTRACE_INJECTION":              "A program took control of another running program, as a debugger does. It can then read its passwords or make it run other code. Expected when you debug something with gdb or strace.",
	"KERNEL_MODULE":                 "A kernel module was loaded or removed. Modules have full control over the system, and rootkits are built as modules. Also normal when a driver is loaded for new hardware or a file system.",
	"BPF_PROG_LOAD":                 "A program loaded eBPF code into the kernel. Such code can watch or change what the whole system does, and some rootkits use it. Monitoring, networking and container tools load eBPF code as well.",
	"PROCESS_MEMORY_ACCESS":         "A program got full access to the memory of another one without using the usual debugging call. It can read passwords and keys there, or inject code. Debuggers, crash reporters and some sandboxes do this too.",
	"RAW_DEVICE_ACCESS":             "A program opened a whole disk or the physical memory directly. It can then read or change every file, whatever its permissions, without a trace. Disk, backup and hardware tools need this as well.",
	"RAW_SOCKET":                    "A program opened a raw network socket. With it, it can read the traffic of other programs or send forged packets. Network tools such as DHCP clients, VPNs and scanners need it too.",
	"CONTAINER_SOCKET_ACCESS":       "A program contacted the service that controls containers, such as Docker. Whoever can do this can start a container with access to everything, and so is effectively root. If it came from inside a container, that container can take over the host. Management tools such as Portainer do this on purpose.",
	"USERNS_CREATE":                 "A process created a user namespace, a separate environment in which it has all the rights of root. It is not root on the real system, but it can reach parts of the kernel that many exploits need. Browsers, sandboxes and container tools do this all the time, so expect false positives and exclude the programs you trust.",
	"CREDENTIAL_ACCESS":             "A program that does not normally need it opened a file with password hashes or private SSH keys. With these, someone can crack passwords or log in as another user. Backup programs and administration scripts read them too.",
	"PERSISTENCE_WRITE":             "A file was changed that makes programs start by themselves or decides who may log in, such as a scheduled job, a service, sudo rules or SSH keys. Intruders use these to keep their access. Changes that you or an installer made look the same.",
	"MASQUERADE_ARGV0":              "A program calls itself by the name of a system service, but its file is a different one. Malware does this to look harmless in a process list. A few programs change their name for other reasons.",
	"SUSPICIOUS_LISTENER":           "A shell, netcat or a quick web server waits for connections from the network. It may be a back door that lets others in. Developers sometimes start these to test something or share a file.",
	"SUSPICIOUS_PORT":               "A program connected to a port that is often used by malware, mining pools or Tor. The port alone is no proof, as other services may use the same number. Look at which program it was and where it connected to.",
	"PORT_SCAN":                     "One process contacted at least 40 different addresses or ports within ten seconds. This is how someone searches a network for targets. Browsers, file sharing and monitoring programs can also reach this number.",
	"DISCOVERY_BURST":               "Several commands that ask about the system, such as whoami, id and uname, ran within seconds. Intruders look around like this right after they get in. Login scripts and system information tools do the same.",
	"SYSCALL_FLOOD":                 "A process makes far more requests to the kernel than usual. It may be an exploit that tries something over and over, a miner or a faulty program. Busy servers, compilers and backups can also reach the limit, which you can set with -syscall-rate.",
	"YARA_MATCH":                    "A program matches a YARA rule, which is a description of known malware or a suspicious technique. The name of the rule says what it looks for. General rules can also match harmless programs.",
	"CLAMAV_SIGNATURE_MATCH":        "A file is identical to one that ClamAV lists as malware. Because the whole file is compared, mistakes are rare. The alert shows the name of the malware and the path.",
	"BINARY_MODIFIED":               "A program is not the same as the one its package installed. An intruder may have replaced it with a manipulated version. It also happens when you changed or rebuilt the program yourself, or in the middle of an update.",
	"UNPACKAGED_SYSTEM_BINARY":      "A program in a system folder does not belong to any installed package. Malware is sometimes placed there to look like part of the system. Software that was installed by hand is there as well.",
	"PACKED_EXECUTABLE":             "A program was started whose content is compressed or disguised, so that it cannot be examined easily. Malware often is. Some commercial and portable programs are packed too.",
	"PROCESS_IMAGE_DELETED":         "The file of a running program has been deleted, or it never was on disk. Malware deletes itself to avoid being found. This is also normal after an update, until the program is restarted.",
	"UNSIGNED_KERNEL_MODULE":        "A kernel module without a valid signature was loaded. Nobody vouches for its origin, and it has full control over the system. Drivers you built yourself, such as those for graphics cards or VirtualBox, are often unsigned.",
	"INTEL_FILE_HASH":               "A program that was run is on a list of known malicious files. Because the whole file is compared, mistakes are rare. Do not run it again, and check how it got here.",
	"INTEL_NETWORK":                 "A program contacted an address that is on a list of known malicious servers. It may be malware talking to whoever controls it. Such lists are sometimes out of date, or name a server that harmless sites share.",
	"INTEL_CMDLINE":                 "A command names an address or website that is on a list of known malicious ones. It may be fetching malware. Such lists are sometimes out of date or include shared websites.",
	"SELF_FILE_TAMPERED":            "perch's own program or one of its rule files was changed or removed. An intruder could do this to switch off the monitoring. Expected if you just updated perch or edited a rule.",
	"SENSOR_BLIND":                  "perch no longer sees test events that it creates itself. It may have been tampered with, or the system is overloaded. Until this is solved, other alerts may be missing.",
	"SENSOR_PROGRAM_REMOVED":        "A part of perch that runs in the kernel has disappeared. Someone with root rights may have removed it to avoid being seen. Restart perch and find out who did it.",
	"BPF_PROGRAM_LOADED":            "A new eBPF program that can watch or influence the system is active in the kernel, and it is not from perch. Some rootkits work like this. Monitoring, networking and container tools use such programs as well.",
	"KPROBE_OR_FTRACE_HOOK_ADDED":   "Something attached itself to a function of the kernel. Rootkits do this to hide files or processes. Tracing and monitoring tools use the same method.",
	"KPROBE_OR_FTRACE_HOOK_REMOVED": "A hook that was attached to the kernel is gone. Someone may be taking down security monitoring. It also happens when a tracing or monitoring tool stops normally.",
	"KERNEL_TAINTED":                "The kernel marked itself as changed, for example because an unsigned or foreign module was loaded, or after an error. A rootkit can cause this. Often it is a graphics driver or VirtualBox.",
	"HIDDEN_KERNEL_MODULE":          "A kernel module is loaded but missing from the official list. Rootkits remove themselves from this list to stay hidden. Treat the machine as compromised until you know the module. A module that was being loaded or removed at that moment can cause it too.",
	"HIDDEN_PROCESS":                "A process is running but does not appear in the list of processes. Rootkits hide programs like this. Treat the machine as compromised until you know better. A very short-lived process can rarely cause it too.",
	"LD_PRELOAD_ACTIVE":             "The file /etc/ld.so.preload is in use. It makes every program load an extra library, which lets rootkits hide files and steal passwords. A few legitimate tools use it; check which library is listed.",
	"SELF_SIGNAL":                   "Another program sent perch a signal that can stop it. An intruder would do this to switch off the monitoring. It also happens when you or the system stop perch.",
	"SELF_TRACE":                    "Another program tried to read or control the memory of perch. It could blind or manipulate the monitoring this way. Expected only if you are debugging perch.",
	"BPF_OBJECT_TAMPERING":          "Another program accessed or detached eBPF programs or their data in the kernel. It could switch off parts of perch this way. Tools such as bpftool cause it too when you only look around.",
	"MONITOR_STOP_REQUESTED":        "Someone stopped perch with \"perch stop\". From then on nothing is monitored until it is started again. Harmless if it was you.",
	"ENFORCEMENT_DENIED":            "perch blocked an action, for example starting a blocked program or an attempt to stop perch or change its files. Nothing happened, but find out who tried it and why.",
	"SELF_PROTECTION_MAP_TAMPERED":  "Someone deleted entries from the lists in the kernel that protect perch and block programs. perch has put them back. This needs root rights and does not happen by accident, so look for an intruder.",
	"SENSOR_EVENTS_DROPPED":         "So much happened at once that perch could not record everything. Alerts from that time may be missing. A very busy system causes this, but someone could also do it on purpose to hide something.",
	"IMA_MEASURED_FILE_CHANGED":     "The kernel's own integrity log shows that the content of a file has changed since it was last used. An intruder may have replaced a program or library. Normal after an update.",
	"ATTEST_SINK_UNREACHABLE":       "perch cannot send its regular sign of life to the other machine that watches over it. The network or that machine may be down. Someone may also have cut the connection to hide what happens here.",
	"ATTEST_SINK_RECOVERED":         "perch can again send its regular sign of life to the machine that watches over it. Check what happened while the connection was down.",
	"UNUSUAL_CHILD_PROCESS":         "A program started another one that it had never started while perch was learning its normal behaviour. An attacker who takes over a program causes such surprises. New versions and rarely used functions do too.",
	"UNUSUAL_OUTBOUND_CONNECTION":   "A program connected to a port that it had never used while perch was learning its normal behaviour. A program that was taken over may talk to an attacker like this. New versions and new settings cause it too.",
	"BASELINE_EVASION_SUSPECTED":    "A program has been active for a long time, but always just too little for perch to learn its normal behaviour. Someone could do this on purpose to avoid detection. Mostly it is simply a program that is rarely used.",
	"CONSOLE_LOGIN":                 "Someone signed in to this console. If it was not you, change the password of that user and check what was done.",
	"CONSOLE_LOGIN_FAILED":          "Someone tried to sign in to this console with a wrong password or an account that is not allowed to. One failure is probably a typing mistake, many may be someone guessing.",
	"CONSOLE_SETTINGS_CHANGED":      "Someone changed the settings of perch in this console. A change can switch off detections, so check it if it was not you.",
	"CONSOLE_RESTART":               "Someone restarted perch from this console. For a moment nothing was monitored.",
}
