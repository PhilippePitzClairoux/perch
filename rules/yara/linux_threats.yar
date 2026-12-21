/*
 * perch bundled YARA rules: generic Linux threat indicators.
 * Loaded with -yara rules/yara (binary built with -tags yara).
 * The "severity" meta (low/medium/high/critical) sets the alert severity.
 */

rule PERCH_UPX_Packed_ELF
{
    meta:
        description = "ELF packed with UPX (common for Linux malware droppers)"
        severity = "medium"
        mitre = "T1027.002"
    strings:
        $upx1 = "UPX!"
        $upx2 = "$Info: This file is packed with the UPX executable packer"
    condition:
        // The UPX header sits right after the program headers; matching
        // anywhere would flag binaries that merely contain the string.
        uint32(0) == 0x464c457f and ($upx1 in (0..1024) or $upx2)
}

rule PERCH_XMRig_Miner
{
    meta:
        description = "XMRig / RandomX cryptocurrency miner"
        severity = "high"
        mitre = "T1496"
    strings:
        $a1 = "xmrig" ascii nocase
        $a2 = "randomx" ascii nocase
        $a3 = "stratum+tcp://" ascii
        $a4 = "--donate-level" ascii
        $a5 = "cryptonight" ascii nocase
        $a6 = "\"nicehash\":" ascii
    condition:
        uint32(0) == 0x464c457f and 3 of them
}

rule PERCH_Mirai_Like_Bot
{
    meta:
        description = "Mirai-family IoT bot strings"
        severity = "high"
        mitre = "T1498"
    strings:
        $s1 = "/bin/busybox MIRAI" ascii
        $s2 = "/dev/watchdog" ascii
        $s3 = "/dev/misc/watchdog" ascii
        $s4 = "TSource Engine Query" ascii
        $s5 = "LCOGQGPTGP" ascii
        $s6 = "/proc/net/tcp" ascii
        $s7 = "POST /cdn-cgi/" ascii
    condition:
        uint32(0) == 0x464c457f and (1 of ($s1, $s5) or 4 of them)
}

rule PERCH_LD_PRELOAD_Rootkit
{
    meta:
        description = "Userland LD_PRELOAD rootkit: hooks readdir/stat to hide files"
        severity = "critical"
        mitre = "T1574.006 T1014"
    strings:
        $p = "/etc/ld.so.preload" ascii
        $h1 = "readdir64" ascii
        $h2 = "readdir" ascii
        $h3 = "fopen64" ascii
        $h4 = "__lxstat" ascii
        $h5 = "dlsym" ascii
        $h6 = "RTLD_NEXT" ascii
        $hide1 = "/proc/net/tcp" ascii
        $hide2 = "pam_authenticate" ascii
    condition:
        uint32(0) == 0x464c457f and uint16(16) == 3 and $p and $h5 and 2 of ($h1, $h2, $h3, $h4) and 1 of ($hide*, $h6)
}

rule PERCH_Reverse_Shell_Script
{
    meta:
        description = "Script containing a reverse shell one-liner"
        severity = "high"
        mitre = "T1059.004"
    strings:
        $b1 = /bash\s+-i\s+>&\s*\/dev\/tcp\/[0-9a-zA-Z.\-]+\/[0-9]{2,5}/
        $b2 = /\/dev\/tcp\/[0-9.]{7,15}\/[0-9]{2,5}\s+0>&1/
        $p1 = /socket\.socket\(.{0,80}\.connect\(\(.{0,80}os\.dup2\(/ 
        $p2 = /pty\.spawn\(["']\/bin\/(ba)?sh["']\)/
        $n1 = /\bnc(at)?\s+(-[a-z]*e\s+\/bin\/(ba)?sh|.{0,40}-e\s+\/bin\/(ba)?sh)/
        $m1 = /mkfifo\s+\/tmp\/\w+;\s*(cat|nc)\s/
    condition:
        filesize < 1MB and any of them
}

rule PERCH_PHP_Webshell
{
    meta:
        description = "PHP web shell: request data passed to code execution"
        severity = "high"
        mitre = "T1505.003"
    strings:
        $php = "<?php" nocase
        $e1 = /(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(base64_decode\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE|SERVER)\[/ nocase
        $e2 = /preg_replace\s*\(\s*['"][^'"]*\/e['"]/ nocase
        $e3 = /create_function\s*\(.{0,40}\$_(GET|POST|REQUEST)/ nocase
        $e4 = /\$\w+\s*=\s*\$_(GET|POST|REQUEST)\[[^\]]+\];\s*@?(eval|system|assert)\(\$\w+\)/ nocase
    condition:
        filesize < 2MB and $php and any of ($e*)
}

rule PERCH_Linux_Ransomware_Note_Strings
{
    meta:
        description = "Linux/ESXi ransomware: encryption + ransom note strings"
        severity = "critical"
        mitre = "T1486"
    strings:
        $n1 = "Your files have been encrypted" ascii nocase
        $n2 = "All your files are encrypted" ascii nocase
        $n3 = "to decrypt your files" ascii nocase
        $n4 = ".onion" ascii
        $v1 = "esxcli vm process kill" ascii
        $v2 = "vim-cmd vmsvc/getallvms" ascii
        $c1 = "chacha" ascii nocase
        $c2 = "curve25519" ascii nocase
        $c3 = "AES" ascii
    condition:
        uint32(0) == 0x464c457f and (1 of ($n1, $n2, $n3)) and ($n4 or 1 of ($v*)) and 1 of ($c*)
}

rule PERCH_Kernel_Rootkit_Module
{
    meta:
        description = "Kernel module with rootkit hooking/hiding symbols"
        severity = "critical"
        mitre = "T1014 T1547.006"
    strings:
        $mod = ".modinfo" ascii
        $k1 = "kallsyms_lookup_name" ascii
        $k2 = "sys_call_table" ascii
        $k3 = "__x64_sys_getdents64" ascii
        $k4 = "filldir" ascii
        $k5 = "register_kprobe" ascii
        $h1 = "hide" ascii nocase
        $h2 = "rootkit" ascii nocase
        $h3 = "unhide" ascii nocase
    condition:
        uint32(0) == 0x464c457f and uint16(16) == 1 and $mod and 2 of ($k*) and 1 of ($h*)
}

rule PERCH_SSH_Backdoor_Strings
{
    meta:
        description = "Trojanised SSH client/server: credential logging or magic password"
        severity = "critical"
        mitre = "T1554 T1556"
    strings:
        $ssh = "OpenSSH" ascii
        $l1 = /\/(tmp|usr\/lib|var\/tmp|dev\/shm)\/\.[a-z0-9._-]{2,20}(log|pass|ssh)/ ascii
        $l2 = "%s:%s@%s" ascii
        $l3 = "user:%s pass:%s" ascii nocase
    condition:
        uint32(0) == 0x464c457f and $ssh and 2 of ($l*)
}

rule PERCH_Linux_C2_Framework_Artifacts
{
    meta:
        description = "Artifacts of known offensive C2 / implant frameworks (Meterpreter, Sliver, Mythic, Merlin, Havoc, PoshC2, Covenant)"
        severity = "critical"
        mitre = "T1071.001"
    strings:
        // Each token is specific enough to a named C2 framework that it is
        // highly unlikely to appear in benign software, so any one is enough.
        // Metasploit / Meterpreter (incl. the Linux "mettle" payload)
        $ms1 = "meterpreter" ascii nocase
        $ms2 = "metsrv" ascii
        $ms3 = "stdapi_sys_process_execute" ascii
        $ms4 = "priv_passwd_get_sam_hashes" ascii
        // Sliver
        $sl1 = "sliverpb." ascii
        $sl2 = "github.com/bishopfox/sliver" ascii
        // Mythic agents (Poseidon, Apfell, Athena, …)
        $my1 = "github.com/MythicAgents" ascii
        $my2 = "MythicC2Profile" ascii
        // Merlin
        $me1 = "github.com/Ne0nd0g/merlin" ascii
        // Havoc / Demon
        $hv1 = "github.com/HavocFramework" ascii
        $hv2 = "KaynLdr" ascii
        // PoshC2 / Covenant Grunt
        $pc1 = "PoshC2" ascii
        $cv1 = "GruntHTTP" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_ELF_Process_Hollowing_Injector
{
    meta:
        description = "ELF that writes another process's memory via ptrace or process_vm_writev (injection)"
        severity = "critical"
        mitre = "T1055.009"
    strings:
        $p1 = "PTRACE_POKETEXT" ascii
        $p2 = "PTRACE_POKEDATA" ascii
        $p3 = "PTRACE_SETREGS" ascii
        $p4 = "PTRACE_ATTACH" ascii
        $p5 = "process_vm_writev" ascii
        $m1 = "/proc/%d/mem" ascii
        $m2 = "/proc/%d/maps" ascii
        $m3 = "/proc/%s/mem" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of ($p*) and 1 of ($m*)
}

rule PERCH_Bash_Env_Backdoor
{
    meta:
        description = "Shell profile / env backdoor exporting a reverse shell or LD_PRELOAD"
        severity = "high"
        mitre = "T1546.004"
    strings:
        $pre = "export LD_PRELOAD=" ascii
        $rc1 = /\/dev\/tcp\/[0-9a-zA-Z.\-]+\/[0-9]{2,5}/
        $rc2 = /PROMPT_COMMAND=.{0,80}(curl|wget|\/dev\/tcp)/
        $rc3 = /trap\s+.{0,60}(bash\s+-i|\/dev\/tcp)/
        $hide = /unset\s+HISTFILE|HISTFILE=\/dev\/null|set\s+\+o\s+history/
    condition:
        filesize < 512KB and (($pre and $hide) or 1 of ($rc*))
}

/*
 * Broad heuristic rules below. They match on generic indicator words rather
 * than framework-specific artifacts, so they cast a wide net but are prone to
 * false positives on benign network/container tooling (Go HTTP clients, the
 * runc/containerd shim, file-transfer utilities). They are kept separate and
 * named "Generic", at medium severity, so an operator can tune or exclude them
 * (e.g. `exclude add -rules YARA_MATCH:PERCH_Generic_*`) independently of the
 * high-confidence rules above.
 */

rule PERCH_Generic_C2_Agent_Strings
{
    meta:
        description = "GENERIC heuristic: C2 / RAT-like strings (beacon, tasking, shell, HTTP UA) — broad, may match benign HTTP/container tooling"
        severity = "medium"
        mitre = "T1071.001"
    strings:
        $b1 = "beacon" ascii nocase
        $b2 = "check_in" ascii nocase
        $b3 = "sleep_interval" ascii nocase
        $b4 = "c2_server" ascii nocase
        $t1 = "/bin/sh" ascii
        $t2 = "cmd_exec" ascii nocase
        $t3 = "upload_file" ascii nocase
        $t4 = "download_file" ascii nocase
        $u1 = "User-Agent:" ascii
        $u2 = "Mozilla/5.0" ascii
    condition:
        uint32(0) == 0x464c457f and 1 of ($b*) and 1 of ($t*) and 1 of ($u*)
}

rule PERCH_Generic_Memfd_Fileless_Loader
{
    meta:
        description = "GENERIC heuristic: anonymous-memfd execution strings (fileless) — broad, also matches runc/containerd's CVE-2019-5736 mitigation"
        severity = "medium"
        mitre = "T1620"
    strings:
        $m1 = "memfd:" ascii
        $s1 = "memfd_create" ascii
        $s2 = "/proc/self/fd/" ascii
        $s3 = "fexecve" ascii
        $s4 = "execveat" ascii
    condition:
        uint32(0) == 0x464c457f and ($m1 or $s1) and 2 of ($s2, $s3, $s4)
}
