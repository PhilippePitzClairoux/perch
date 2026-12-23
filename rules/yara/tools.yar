/*
 * Known attack tools and malware components, recognised by what is inside them:
 * browser identifications, messages, magic numbers and package names. Unlike
 * the rules in rules/attack, which look at names and commands, these still
 * match when the file was renamed.
 *
 * Every string was taken from the source code or an official build of the tool
 * named in "reference". Many of these tools have honest uses, for example
 * agreed security tests; "severity" takes that into account.
 *
 * Tools written in Go are recognised by the name of their main package, which
 * the compiler records in the program.
 */

rule PERCH_Tool_Sliver
{
    meta:
        description = "Sliver: remote control of hacked machines"
        severity = "critical"
        mitre = "T1219"
        reference = "https://github.com/bishopfox/sliver"
    strings:
        $main = "path\tgithub.com/bishopfox/sliver" ascii
        $pkg = "github.com/bishopfox/sliver/" ascii
        $pb = "sliverpb." ascii
        $pb2 = "/sliver/protobuf/sliverpb" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or #pb > 20 or $pb2)
}

rule PERCH_Tool_Merlin_Agent
{
    meta:
        description = "Merlin agent: remote control of hacked machines"
        severity = "critical"
        mitre = "T1219,T1071.001"
        reference = "https://github.com/Ne0nd0g/merlin-agent"
    strings:
        $main = "path\tgithub.com/Ne0nd0g/merlin-agent" ascii
        $pkg = "github.com/Ne0nd0g/merlin-agent/" ascii
        $s1 = "github.com/Ne0nd0g/merlin-message" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_Mythic_Poseidon
{
    meta:
        description = "Poseidon, an agent of the Mythic framework: remote control of hacked machines"
        severity = "critical"
        mitre = "T1219"
        reference = "https://github.com/MythicAgents/poseidon"
    strings:
        $main = "path\tgithub.com/MythicAgents/poseidon" ascii
        $pkg = "github.com/MythicAgents/poseidon/" ascii
        $s1 = "poseidon/Payload_Type/poseidon/agent_code/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_Havoc
{
    meta:
        description = "Havoc framework: controls hacked machines"
        severity = "critical"
        mitre = "T1219"
        reference = "https://github.com/HavocFramework/Havoc"
    strings:
        $a = "Havoc Framework [Version: " ascii
        $b = "github.com/HavocFramework/Havoc" ascii
        $c = "havoc.Demon" ascii
        $d = "teamserver/pkg/agent" ascii
    condition:
        $a or 2 of them
}

rule PERCH_Tool_Empire
{
    meta:
        description = "Empire: controls hacked machines"
        severity = "critical"
        mitre = "T1219,T1059.006"
        reference = "https://github.com/BC-SECURITY/Empire"
    strings:
        $a = "Empire-Server (+https://github.com/BC-SECURITY/Empire)" ascii
        $b = "from empire.main import main" ascii
        $c = "Powershell Empire installer" ascii
        $d = "COMP_RATIO" ascii
        $e = "class ZipImportError(ImportError)" ascii
        $f = "def install_hook(repoName)" ascii
        $g = "./ps-empire" ascii
    condition:
        $a or $b or $c or #g > 3 or ($d and ($e or $f))
}

rule PERCH_Tool_Pupy
{
    meta:
        description = "Pupy: remote control of hacked machines"
        severity = "critical"
        mitre = "T1219,T1059.006"
        reference = "https://github.com/n1nj4sec/pupy"
    strings:
        $a = "from pupy.cli.pupysh import" ascii
        $b = "import marshal,pupy.agent" ascii
        $c = "pupy.agent.main(" ascii
        $d = "pupy.pupylib" ascii
        $e = "contact@n1nj4.eu" ascii
        $f = "pupyimporter" ascii
        $g = "PupyClient(id=" ascii
    condition:
        $a or $b or $c or 2 of them
}

rule PERCH_Tool_PoshC2_Python
{
    meta:
        description = "PoshC2 implant for Linux: remote control of hacked machines"
        severity = "critical"
        mitre = "T1219,T1059.006"
        reference = "https://github.com/nettitude/PoshC2"
    strings:
        $a = "if pykey in b and pyhash == s and cstr < kdn" ascii
        $b = "pykey=\"" ascii
        $c = "pyhash=\"" ascii
        $d = "serverclean=[" ascii
        $e = "kdn=time.strptime(" ascii
    condition:
        $a or 3 of them
}

rule PERCH_Tool_Villain_HoaxShell
{
    meta:
        description = "Villain or HoaxShell: controls hacked machines through reverse shells"
        severity = "critical"
        mitre = "T1219,T1059"
        reference = "https://github.com/t3l3machus/Villain"
    strings:
        $a = "from Core.settings import Villain" ascii
        $b = "Listening for hoaxshell traffic" ascii
        $c = "hoaxshell > " ascii
        $d = "Villain C2 Framework" ascii
        $e = "t3l3machus/hoaxshell" ascii
        $f = "t3l3machus/Villain" ascii
    condition:
        $a or 2 of them
}

rule PERCH_Tool_HoaxShell_Curl_Payload
{
    meta:
        description = "Reverse shell of HoaxShell or Villain that asks for commands with curl"
        severity = "critical"
        mitre = "T1059.004,T1071.001"
        reference = "https://github.com/t3l3machus/Villain"
    strings:
        $a = /while\s*:;\s*do\s+c=\$\(curl\s+-s\w*\s+"?\$p\$s\// ascii
        $b = "if [ $r == byee ]" ascii
        $c = /r=\$\(eval\s+"\$c"\s+2>&1\)/ ascii
    condition:
        2 of them
}

rule PERCH_Tool_Pwncat
{
    meta:
        description = "pwncat: receives reverse shells and takes over machines with them"
        severity = "high"
        mitre = "T1059.004,T1105"
        reference = "https://github.com/calebstewart/pwncat"
    strings:
        $a = "from pwncat.__main__ import main" ascii
        $b = "Welcome to [red]pwncat[/red]" ascii
        $c = "import pwncat.manager" ascii
        $d = "__PWNCAT_HASH__" ascii
    condition:
        any of them
}

rule PERCH_Tool_Evil_WinRM
{
    meta:
        description = "Evil-WinRM: opens a remote shell on Windows machines"
        severity = "high"
        mitre = "T1021"
        reference = "https://github.com/Hackplayers/evil-winrm"
    strings:
        $a = "Evil-WinRM shell v" ascii
        $b = "class EvilWinRM" ascii
        $c = "The ultimate WinRM shell for hacking/pentesting" ascii
        $d = "Bypass-4MSI" ascii
        $e = "gem 'evil-winrm'" ascii
        $f = "load Gem.activate_bin_path('evil-winrm'" ascii
    condition:
        any of them
}

rule PERCH_Tool_reGeorg_Tunnel
{
    meta:
        description = "reGeorg page on a web server: lets an intruder into the internal network"
        severity = "critical"
        mitre = "T1505.003,T1090.001"
        reference = "https://github.com/sensepost/reGeorg"
    strings:
        $a = /Georg says, .{1,4}All seems fine/ ascii
    condition:
        $a
}

rule PERCH_Tool_Neo_reGeorg_Tunnel
{
    meta:
        description = "Neo-reGeorg page on a web server: lets an intruder into the internal network"
        severity = "critical"
        mitre = "T1505.003,T1090.001"
        reference = "https://github.com/L-codes/Neo-reGeorg"
    strings:
        $a = "blv_decode" ascii
        $b = "blv_encode" ascii
        $c = "REDIRECTURL" ascii
        $d = "FORCEREDIRECT" ascii
        $e = "\"CONNECT\"" ascii
        $n1 = "NeoregReponseFormatError" ascii
        $n2 = "NEOREGBODY" ascii
    condition:
        any of ($n*) or ($a and $b and 1 of ($c,$d,$e))
}

rule PERCH_Tool_reGeorg_Client
{
    meta:
        description = "reGeorg client: uses a page on a hacked web server as a way into its network"
        severity = "high"
        mitre = "T1090.001,T1572"
        reference = "https://github.com/sensepost/reGeorg"
    strings:
        $a = "Socks server for reGeorg HTTP(s) tunneller" ascii
        $b = "?cmd=connect&target=%s&port=%d" ascii
    condition:
        any of them
}

rule PERCH_Tool_Weevely
{
    meta:
        description = "Weevely: controls a web server through a hidden page"
        severity = "critical"
        mitre = "T1505.003"
        reference = "https://github.com/epinna/weevely3"
    strings:
        $a = "from weevely.main import" ascii
        $b = "from weevely.core.sessions import" ascii
        $c = "from weevely.core import generate" ascii
        $d = "Type 'quit' to return to weevely shell" ascii
        $p1 = /\$k="[0-9a-f]{8}";\s*\$kh="[0-9a-f]{12}";\s*\$kf="[0-9a-f]{12}"/ ascii
        $p2 = "@eval(@gzuncompress(@x(@base64_decode($m[1]),$k)))" ascii
    condition:
        any of them
}

rule PERCH_Tool_Diamorphine_Rootkit
{
    meta:
        description = "Diamorphine: kernel module that hides programs and files"
        severity = "critical"
        mitre = "T1014,T1547.006"
        reference = "https://github.com/m0nad/Diamorphine"
    strings:
        $a = "diamorphine_secret" ascii
        $b = "diamorphine_init" ascii
        $c = "diamorphine_cleanup" ascii
        $d = "diamorphine: using vmap alias" ascii
        $e = "m0nad" ascii
    condition:
        $a or $d or 2 of them
}

rule PERCH_Tool_Reptile_Rootkit
{
    meta:
        description = "Reptile: kernel module that hides programs and opens a back door"
        severity = "critical"
        mitre = "T1014,T1205"
        reference = "https://github.com/f0rb1dd3n/Reptile"
    strings:
        $a = "Reptile Packet Sender" ascii
        $b = "Reptile Client" ascii
        $c = "Reptile Shell" ascii
        $d = "reptile-client> " ascii
        $e = "/lib/udev/reptile" ascii
        $f = "reptile_module" ascii
        $g = "Reptile Wins" ascii
        $h = "khook_" ascii
    condition:
        $a or $d or $g or $h and $f or 2 of ($b,$c,$e,$f)
}

rule PERCH_Tool_Azazel_Rootkit
{
    meta:
        description = "Azazel: library that hides programs and opens a back door"
        severity = "critical"
        mitre = "T1574.006,T1014,T1556.003"
        reference = "https://github.com/chokepoint/azazel"
    strings:
        $a = "[-] azazel.so loaded." ascii
        $x1 = "Don't scratch the walls" xor(0xfe)
        $x2 = "CLEANUP_LOGS" xor(0xfe)
        $x3 = "ld.so.preload" xor(0xfe)
        $x4 = "/proc/net/tcp" xor(0xfe)
        $x5 = "HISTFILE=/dev/null" xor(0xfe)
    condition:
        $a or 2 of ($x*)
}

rule PERCH_Tool_BEURK_Rootkit
{
    meta:
        description = "BEURK: library that hides programs and opens a back door"
        severity = "critical"
        mitre = "T1574.006,T1014,T1556.003"
        reference = "https://github.com/unix-thrust/beurk"
    strings:
        $a = "[BEURK_ERROR" ascii
        $b = "[BEURK]: FATAL ERROR" ascii
        $x1 = "BEURK_ATTACKER" xor
        $x2 = "_BEURK_" xor
        $x3 = "beurkroot" xor
        $x4 = "b3urkR0cks" xor
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_Tool_Jynx2_Rootkit
{
    meta:
        description = "Jynx2: library that hides programs and opens a back door"
        severity = "critical"
        mitre = "T1574.006,T1014"
        reference = "https://github.com/chokepoint/Jynx2"
    strings:
        $a = "[-] jynx2.so loaded." ascii
        $b = "XxJynx" ascii
        $c = "Bump with shell." ascii
    condition:
        any of them
}

rule PERCH_Tool_Hydra
{
    meta:
        description = "THC-Hydra: tries many passwords on other machines"
        severity = "high"
        mitre = "T1110.001,T1110.003,T1110.004"
        reference = "https://github.com/vanhauser-thc/thc-hydra"
    strings:
        $ua1 = "Mozilla/5.0 (Hydra)" ascii
        $ua2 = "Mozilla/4.0 (Hydra)" ascii
        $ua3 = "Mozilla 5.0 (Hydra Proxy Auth)" ascii
        $ua4 = "Mozilla/5.0 (Hydra Proxy)" ascii
        $b = "thc-hydra - use only " ascii
        $c = "Hydra bruteforce password generation option usage" ascii
    condition:
        any of them
}

rule PERCH_Tool_Medusa
{
    meta:
        description = "Medusa: tries many passwords on other machines"
        severity = "high"
        mitre = "T1110.001,T1110.003"
        reference = "https://github.com/jmk-foofus/medusa"
    strings:
        $a = "JoMo-Kun / Foofus Networks" ascii
        $b = "Mozilla/1.22 (compatible; MSIE 10.0; Windows 3.1)" ascii
        $c = "g3rg3 gerg" ascii
    condition:
        uint32(0) == 0x464c457f and ($a or $c or ($b and filesize < 1MB))
}

rule PERCH_Tool_Ncrack
{
    meta:
        description = "Ncrack: tries many passwords on other machines"
        severity = "high"
        mitre = "T1110.001"
        reference = "https://github.com/nmap/ncrack"
    strings:
        $a = "Usage: ncrack [Options] {target and service specification}" ascii
        $b = "ncrack -v -T5 https://" ascii
    condition:
        any of them
}

rule PERCH_Tool_Patator
{
    meta:
        description = "Patator: tries many passwords on other machines"
        severity = "high"
        mitre = "T1110.001,T1110.003"
        reference = "https://github.com/lanjelot/patator"
    strings:
        $a = "__banner__  = 'Patator" ascii
        $b = "from patator.patator import" ascii
        $c = "lanjelot/patator" ascii
        $d = "%prog host=10.0.0.1 user=FILE0" ascii
    condition:
        any of them
}

rule PERCH_Tool_Crowbar
{
    meta:
        description = "Crowbar: tries many passwords or keys on other machines"
        severity = "high"
        mitre = "T1110.001"
        reference = "https://github.com/galkan/crowbar"
    strings:
        $a = "Crowbar v%s" ascii
        $b = "crowbar.log" ascii
        $c = "github.com/galkan/crowbar" ascii
        $d = "from lib.main import Main" ascii
        $f = "Crowbar" ascii
    condition:
        $a or $c or 2 of ($b,$d,$f)
}

rule PERCH_Tool_Brutespray
{
    meta:
        description = "Brutespray: tries many passwords on other machines"
        severity = "high"
        mitre = "T1110.001,T1110.003"
        reference = "https://github.com/x90skysn3k/brutespray"
    strings:
        $main = "path\tgithub.com/x90skysn3k/brutespray" ascii
        $pkg = "github.com/x90skysn3k/brutespray/" ascii
        $s1 = "SVN/1.14.0 (brutespray)" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_Legba
{
    meta:
        description = "Legba: tries many passwords on other machines"
        severity = "high"
        mitre = "T1110.001,T1110.003"
        reference = "https://github.com/evilsocket/legba"
    strings:
        $a = "A fast multi protocol credential bruteforcer/sprayer/enumerator" ascii
        $b = "legba::plugins" ascii
        $c = "src/plugins/port_scanner/grabbers" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_Tool_Kerbrute
{
    meta:
        description = "Kerbrute: finds accounts and tries passwords in a Windows domain"
        severity = "high"
        mitre = "T1110.003,T1087.002"
        reference = "https://github.com/ropnop/kerbrute"
    strings:
        $main = "path\tgithub.com/ropnop/kerbrute" ascii
        $pkg = "github.com/ropnop/kerbrute/" ascii
        $s1 = "has no pre auth required. Dumping hash to crack offline" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_John_the_Ripper
{
    meta:
        description = "John the Ripper: finds the passwords that belong to stolen hashes"
        severity = "high"
        mitre = "T1110.002"
        reference = "https://github.com/openwall/john"
    strings:
        $a = "John the Ripper" ascii
        $b = "--wordlist" ascii
        $c = "$JOHN/john.conf" ascii
        $d = "john.pot" ascii
        $e = "Openwall" ascii
    condition:
        uint32(0) == 0x464c457f and $a and 2 of them
}

rule PERCH_Tool_Hashcat
{
    meta:
        description = "hashcat: finds the passwords that belong to stolen hashes"
        severity = "high"
        mitre = "T1110.002"
        reference = "https://github.com/hashcat/hashcat"
    strings:
        $a = "hashcat.potfile" ascii
        $b = "hashcat.hcstat2" ascii
        $c = "hashcat.dictstat2" ascii
        $d = "hashcat (%s) starting" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule PERCH_Tool_LaZagne
{
    meta:
        description = "LaZagne: collects the passwords stored on a machine"
        severity = "critical"
        mitre = "T1555,T1003.007,T1003.008,T1552.001"
        reference = "https://github.com/AlessandroZ/LaZagne"
    strings:
        $a = "from lazagne.config" ascii
        $b = "lazagne.softwares." ascii
        $d = "The LaZagne Project" ascii
    condition:
        $a or $b or $d
}

rule PERCH_Tool_MimiPenguin
{
    meta:
        description = "MimiPenguin: reads passwords from the memory of programs"
        severity = "critical"
        mitre = "T1003.007"
        reference = "https://github.com/huntergregal/mimipenguin"
    strings:
        $a = "MimiPenguin Results:" ascii
        $b = "Even mimikatz requires administrator" ascii
        $c = "Root required - You are dumping memory" ascii
        $d = "huntergregal" ascii
        $e = "splayManager[0-9]" ascii
        $f = "class PasswordFinder" ascii
    condition:
        any of ($a,$b,$c,$f) or 2 of them
}

rule PERCH_Tool_Linikatz
{
    meta:
        description = "Linikatz: copies the passwords and tickets of domain accounts"
        severity = "critical"
        mitre = "T1003.005,T1003.007,T1558.005"
        reference = "https://github.com/CiscoCXSecurity/linikatz"
    strings:
        $a = "unix_cached_ad_hashes" ascii
        $b = "VAS process dump (" ascii
        $c = "PBIS process dump (" ascii
        $d = "Kerberos process dump (" ascii
    condition:
        2 of them
}

rule PERCH_Tool_Tickey
{
    meta:
        description = "Tickey: takes Kerberos tickets out of the kernel"
        severity = "critical"
        mitre = "T1558,T1055.008"
        reference = "https://github.com/TarlogicSecurity/tickey"
    strings:
        $a = "Tickey - Copyright" ascii
        $b = "root detected, so... DUMP ALL THE TICKETS!!" ascii
        $c = "Injection required to extract other users tickets" ascii
    condition:
        any of them
}

rule PERCH_Tool_KeyTabExtract
{
    meta:
        description = "KeyTabExtract: takes password hashes out of Kerberos key files"
        severity = "high"
        mitre = "T1558,T1552.001"
        reference = "https://github.com/sosdave/KeyTabExtract"
    strings:
        $a = "KeyTabExtract. Extract NTLM Hashes from KeyTab files" ascii
        $b = "Will attempt to extract NTLM hash" ascii
    condition:
        any of them
}

rule PERCH_Tool_Logkeys
{
    meta:
        description = "logkeys: records everything typed on the keyboard"
        severity = "critical"
        mitre = "T1056.001"
        reference = "https://github.com/kernc/logkeys"
    strings:
        $ua = "User-Agent: logkeys (https://github.com/kernc/logkeys)" ascii
        $a = "/var/run/logkeys.upload.pid" ascii
        $b = "logkeys homepage: " ascii
    condition:
        any of them
}

rule PERCH_Tool_JWT_Tool
{
    meta:
        description = "jwt_tool: forges the login tokens of websites"
        severity = "high"
        mitre = "T1606"
        reference = "https://github.com/ticarpi/jwt_tool"
    strings:
        $ua = "Win64; x64) jwt_tool" ascii
        $a = "jwt_inject_" ascii
        $b = "jwt_tool_version" ascii
        $c = "Injected kid claim - null-signed" ascii
    condition:
        $ua or 2 of them
}

rule PERCH_Tool_Flask_Unsign
{
    meta:
        description = "Flask-Unsign: forges the login cookies of websites"
        severity = "high"
        mitre = "T1606.001,T1110.002"
        reference = "https://github.com/Paradoxis/Flask-Unsign"
    strings:
        $a = "from flask_unsign.__main__ import main" ascii
        $b = "Flask-Unsign/{__version__}" ascii
        $c = "Flask Unsign is a penetration testing utility" ascii
    condition:
        any of them
}

rule PERCH_Tool_Shimit
{
    meta:
        description = "shimit: forges logins to cloud services (Golden SAML)"
        severity = "critical"
        mitre = "T1606"
        reference = "https://github.com/cyberark/shimit"
    strings:
        $a = "shimit" ascii
        $b = "from aws import AWS" ascii
        $c = "SAMLResponse" ascii nocase
        $d = "TOOL_DESCRIPTION" ascii
    condition:
        $b and 1 of ($a,$c,$d)
}

rule PERCH_Tool_Impacket_Kerberos
{
    meta:
        description = "Impacket: steals or forges logins of a Windows domain"
        severity = "critical"
        mitre = "T1558"
        reference = "https://github.com/fortra/impacket"
    strings:
        $i = "from impacket" ascii
        $a = "class GetUserSPNs" ascii
        $b = "class GetUserNoPreAuth" ascii
        $c = "class TICKETER" ascii
        $d = "class GETST" ascii
        $e = "class GETTGT" ascii
        $f = "class RAISECHILD" ascii
        $g = "class MS14_068" ascii
    condition:
        $i and any of ($a,$b,$c,$d,$e,$f,$g)
}

rule PERCH_Tool_Impacket_Secretsdump
{
    meta:
        description = "Impacket secretsdump: copies all passwords of a Windows machine or domain"
        severity = "critical"
        mitre = "T1003"
        reference = "https://github.com/fortra/impacket"
    strings:
        $i = "from impacket" ascii
        $a = "class DumpSecrets" ascii
    condition:
        $i and $a
}

rule PERCH_Tool_Impacket_Remote_Execution
{
    meta:
        description = "Impacket: runs commands on Windows machines"
        severity = "critical"
        mitre = "T1021"
        reference = "https://github.com/fortra/impacket"
    strings:
        $i = "from impacket" ascii
        $a = "class PSEXEC" ascii
        $b = "class WMIEXEC" ascii
        $c = "class CMDEXEC" ascii
        $d = "class TSCH_EXEC" ascii
        $e = "class DCOMEXEC" ascii
    condition:
        $i and any of ($a,$b,$c,$d,$e)
}

rule PERCH_Tool_Impacket_Relay
{
    meta:
        description = "ntlmrelayx or krbrelayx: passes intercepted Windows logins on to other machines"
        severity = "critical"
        mitre = "T1557"
        reference = "https://github.com/fortra/impacket"
    strings:
        $a = "from impacket.examples.ntlmrelayx" ascii
        $b = "NTLMRelayxConfig" ascii
        $c = "PROTOCOL_ATTACKS" ascii
    condition:
        $a and any of ($b,$c)
}

rule PERCH_Tool_Impacket_Discovery
{
    meta:
        description = "Impacket: lists the users of a Windows machine or domain"
        severity = "high"
        mitre = "T1087.002"
        reference = "https://github.com/fortra/impacket"
    strings:
        $i = "from impacket" ascii
        $a = "class LSALookupSid" ascii
        $b = "class SAMRDump" ascii
        $c = "class GetADUsers" ascii
    condition:
        $i and any of ($a,$b,$c)
}

rule PERCH_Tool_Impacket_Script
{
    meta:
        description = "Script that uses Impacket to work with or attack Windows machines"
        severity = "medium"
        reference = "https://github.com/fortra/impacket"
    strings:
        $i = "from impacket" ascii
        $a = "version.BANNER" ascii
    condition:
        all of them
}

rule PERCH_Tool_PrinterBug
{
    meta:
        description = "printerbug: makes a Windows machine log in to the attacker"
        severity = "critical"
        mitre = "T1557"
        reference = "https://github.com/dirkjanm/krbrelayx"
    strings:
        $i = "from impacket" ascii
        $a = "class PrinterBug" ascii
        $b = "RpcRemoteFindFirstPrinterChangeNotification" ascii
    condition:
        $i and ($a or $b)
}

rule PERCH_Tool_Targeted_Kerberoast
{
    meta:
        description = "targetedKerberoast: collects hashes of Windows domain accounts"
        severity = "critical"
        mitre = "T1558"
        reference = "https://github.com/ShutdownRepo/targetedKerberoast"
    strings:
        $a = "Starting kerberoast attacks" ascii
        $b = "attempting a targeted Kerberoasting now" ascii
    condition:
        any of them
}

rule PERCH_Tool_PyWhisker
{
    meta:
        description = "pyWhisker: adds a hidden login to a Windows domain account"
        severity = "critical"
        mitre = "T1098,T1556"
        reference = "https://github.com/ShutdownRepo/pywhisker"
    strings:
        $a = "from pywhisker.pywhisker import main" ascii
        $b = "Updated the msDS-KeyCredentialLink attribute of the target object" ascii
    condition:
        any of them
}

rule PERCH_Tool_Certipy
{
    meta:
        description = "Certipy: attacks the certificate service of a Windows domain"
        severity = "critical"
        mitre = "T1649"
        reference = "https://github.com/ly4k/Certipy"
    strings:
        $a = "from certipy.entry import main" ascii
        $b = "from certipy.commands.parsers import" ascii
        $c = "Active Directory Certificate Services enumeration and abuse" ascii
    condition:
        any of them
}

rule PERCH_Tool_NetExec
{
    meta:
        description = "NetExec or CrackMapExec: attacks many Windows machines at once"
        severity = "critical"
        mitre = "T1110.003,T1135"
        reference = "https://github.com/Pennyw0rth/NetExec"
    strings:
        $a = "from nxc.netexec import main" ascii
        $b = "from cme.crackmapexec import main" ascii
        $c = "from nxc.nxcdb import main" ascii
        $d = "from nxc.loaders" ascii
        $e = "from cme.crackmapexec" ascii
    condition:
        any of them
}

rule PERCH_Tool_BloodHound_Collector
{
    meta:
        description = "BloodHound: maps who has power over what in a Windows domain"
        severity = "critical"
        mitre = "T1087.002,T1069.002"
        reference = "https://github.com/dirkjanm/BloodHound.py"
    strings:
        $a = "Python based ingestor for BloodHound" ascii
        $b = /import bloodhound\s+bloodhound\.main\(\)/ ascii
        $c = "from bloodhound import main" ascii
    condition:
        any of them
}

rule PERCH_Tool_Domain_Dump
{
    meta:
        description = "ldapdomaindump or adidnsdump: copies the directory of a Windows domain"
        severity = "high"
        mitre = "T1087.002,T1069.002,T1018"
        reference = "https://github.com/dirkjanm/ldapdomaindump"
    strings:
        $a = /import ldapdomaindump\s+ldapdomaindump\.main\(\)/ ascii
        $b = "from ldapdomaindump import main" ascii
        $c = "from adidnsdump import main" ascii
        $d = "Active Directory information dumper via LDAP" ascii
        $e = "Active Directory Integrated DNS dumping by any authenticated user" ascii
    condition:
        any of them
}

rule PERCH_Tool_Enum4linux
{
    meta:
        description = "enum4linux: lists users and shared folders of Windows machines"
        severity = "high"
        mitre = "T1087.002,T1135"
        reference = "https://github.com/cddmp/enum4linux-ng"
    strings:
        $a = "ENUM4LINUX - next generation" ascii
        $b = "https://github.com/cddmp/enum4linux-ng" ascii
        $c = "Starting enum4linux v" ascii
    condition:
        any of them
}

rule PERCH_Tool_SMB_Share_Search
{
    meta:
        description = "SMBMap or MANSPIDER: searches shared folders of other machines"
        severity = "high"
        mitre = "T1135,T1039"
        reference = "https://github.com/ShawnDEvans/smbmap"
    strings:
        $a = "from smbmap.smbmap import main" ascii
        $b = "SMBMap is a handy SMB enumeration tool" ascii
        $c = "from man_spider.manspider import main" ascii
        $d = "MANSPIDER command executed: " ascii
    condition:
        any of them
}

rule PERCH_Tool_Responder
{
    meta:
        description = "Responder: pretends to be other machines to collect Windows logins"
        severity = "critical"
        mitre = "T1557,T1040"
        reference = "https://github.com/lgandx/Responder"
    strings:
        $a = "[!] Responder must be run as root." ascii
        $b = "from Responder import main" ascii
        $c = "ResponderConfigDump" ascii
        $d = "Responder/logs/" ascii
    condition:
        any of them
}

rule PERCH_Tool_Mitm6
{
    meta:
        description = "mitm6: redirects the traffic of Windows machines"
        severity = "critical"
        mitre = "T1557,T1557.003"
        reference = "https://github.com/dirkjanm/mitm6"
    strings:
        $a = "from mitm6.mitm6 import main" ascii
        $b = "Starting mitm6 using the following configuration" ascii
    condition:
        any of them
}

rule PERCH_Tool_Dsniff
{
    meta:
        description = "dsniff: intercepts traffic and collects passwords"
        severity = "critical"
        mitre = "T1040,T1557.002"
        reference = "https://www.monkey.org/~dugsong/dsniff/"
    strings:
        $a = "Usage: arpspoof [-i interface]" ascii
        $b = "Usage: dsniff [-cdmn]" ascii
        $c = "Usage: dnsspoof [-i interface]" ascii
        $d = "Usage: macof [-s src]" ascii
        $e = "Usage: webmitm [-d]" ascii
        $f = "Usage: sshmitm [-d]" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_Tool_Ettercap
{
    meta:
        description = "Ettercap: intercepts and changes the traffic of other machines"
        severity = "critical"
        mitre = "T1557,T1557.002,T1040"
        reference = "https://github.com/Ettercap/ettercap"
    strings:
        $a = "libettercap_init" ascii
        $b = "libettercap_ui_start" ascii
        $c = "set_unified_sniff" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule PERCH_Tool_Bettercap
{
    meta:
        description = "bettercap: intercepts and changes the traffic of other machines"
        severity = "high"
        mitre = "T1557,T1557.002,T1040"
        reference = "https://github.com/bettercap/bettercap"
    strings:
        $main = "path\tgithub.com/bettercap/bettercap" ascii
        $pkg = "github.com/bettercap/bettercap/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20)
}

rule PERCH_Tool_LinPEAS
{
    meta:
        description = "LinPEAS: looks for ways to become root"
        severity = "high"
        mitre = "T1082,T1083,T1552.001"
        reference = "https://github.com/peass-ng/PEASS-ng"
    strings:
        $a = "by carlospolop" ascii
        $b = "linpeas-finds.XXXXXX" ascii
        $c = "Do you like PEASS?" ascii
        $d = "# Fat linpeas: " ascii
        $e = "Force linpeas execution" ascii
        $f = "peass-ng/PEASS-ng" ascii
        $g = "/PEASS-ng/sh2bin/" ascii
    condition:
        $g or 2 of them
}

rule PERCH_Tool_LinEnum
{
    meta:
        description = "LinEnum: looks for ways to become root"
        severity = "high"
        mitre = "T1082,T1083,T1087.001"
        reference = "https://github.com/rebootuser/LinEnum"
    strings:
        $a = "Local Linux Enumeration & Privilege Escalation Script" ascii
        $b = "www.rebootuser.com | @rebootuser" ascii
    condition:
        any of them
}

rule PERCH_Tool_Linux_Smart_Enumeration
{
    meta:
        description = "linux-smart-enumeration: looks for ways to become root"
        severity = "high"
        mitre = "T1082,T1083"
        reference = "https://github.com/diego-treitos/linux-smart-enumeration"
    strings:
        $a = "diego-treitos/linux-smart-enumeration" ascii
        $b = "lse_run_tests" ascii
        $c = "lse_version=" ascii
        $d = "lse_is_version_bigger" ascii
    condition:
        2 of them
}

rule PERCH_Tool_Linux_Exploit_Suggester
{
    meta:
        description = "linux-exploit-suggester: lists the known holes of this system"
        severity = "high"
        mitre = "T1082,T1518"
        reference = "https://github.com/The-Z-Labs/linux-exploit-suggester"
    strings:
        $a = "linux-exploit-suggester $VERSION" ascii
        $b = "mzet-/linux-exploit-suggester" ascii
        $c = "The-Z-Labs/linux-exploit-suggester" ascii
    condition:
        any of ($a,$b,$c)
}

rule PERCH_Tool_Pspy
{
    meta:
        description = "pspy: watches the programs of other users without being root"
        severity = "high"
        mitre = "T1057"
        reference = "https://github.com/dominicbreuker/pspy"
    strings:
        $main = "path\tgithub.com/dominicbreuker/pspy" ascii
        $pkg = "github.com/dominicbreuker/pspy/" ascii
        $s1 = "pspy - version: %s - Commit SHA: %s" ascii
        $s2 = "pspy can watch your system for new processes" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_Traitor
{
    meta:
        description = "traitor: uses security holes to become root"
        severity = "critical"
        mitre = "T1068,T1548"
        reference = "https://github.com/liamg/traitor"
    strings:
        $main = "path\tgithub.com/liamg/traitor" ascii
        $pkg = "github.com/liamg/traitor/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20)
}

rule PERCH_Tool_GTFONow
{
    meta:
        description = "GTFONow: becomes root by abusing installed programs"
        severity = "critical"
        mitre = "T1548.001,T1548.003"
        reference = "https://github.com/Frissi0n/GTFONow"
    strings:
        $a = "Automatic privilege escalation using GTFOBins" ascii
        $b = "Thanks for using GTFONow!" ascii
    condition:
        any of them
}

rule PERCH_Tool_PwnKit_Exploit
{
    meta:
        description = "PwnKit: becomes root through a hole in pkexec (CVE-2021-4034)"
        severity = "critical"
        mitre = "T1068"
        reference = "https://github.com/ly4k/PwnKit"
    strings:
        $a = "SHELL=pkexec" ascii
        $b = ".pkexec/pkexec.so" ascii
        $c = ".pkexec/gconv-modules" ascii
        $d = "GCONV_PATH=./" ascii
        $e = "GCONV_PATH=.pkexec" ascii
        $f = "Exploit failed. Target is most likely patched." ascii
    condition:
        2 of them
}

rule PERCH_Tool_Dirty_COW_Exploit
{
    meta:
        description = "Dirty COW: becomes root through a hole in old kernels (CVE-2016-5195)"
        severity = "critical"
        mitre = "T1068"
        reference = "https://github.com/firefart/dirtycow"
    strings:
        $a = "/tmp/passwd.bak" ascii
        $b = "madvise" ascii
        $c = "ptrace" ascii
        $d = "Please enter the new password: " ascii
        $e = "/proc/self/mem" ascii
        $f = "madviseThread" ascii
        $g = "dirtycow" ascii nocase
    condition:
        (uint32(0) == 0x464c457f or $f) and (($a and $d) or ($f and $e) or ($g and $b and ($c or $e)))
}

rule PERCH_Tool_DeepCE
{
    meta:
        description = "deepce: looks for ways out of a container"
        severity = "critical"
        mitre = "T1611,T1613"
        reference = "https://github.com/stealthcopter/deepce"
    strings:
        $a = "deepce should be used for authorized penetration testing" ascii
        $b = "stealthcopter/deepce" ascii
    condition:
        any of them
}

rule PERCH_Tool_CDK
{
    meta:
        description = "CDK: breaks out of containers and attacks Kubernetes"
        severity = "critical"
        mitre = "T1611,T1613,T1609"
        reference = "https://github.com/cdk-team/CDK"
    strings:
        $main = "path\tgithub.com/cdk-team/CDK" ascii
        $pkg = "github.com/cdk-team/CDK/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20)
}

rule PERCH_Tool_Peirates
{
    meta:
        description = "Peirates: attacks Kubernetes clusters"
        severity = "critical"
        mitre = "T1613,T1528,T1609"
        reference = "https://github.com/inguardians/peirates"
    strings:
        $main = "path\tgithub.com/inguardians/peirates" ascii
        $pkg = "github.com/inguardians/peirates/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20)
}

rule PERCH_Tool_Chisel
{
    meta:
        description = "chisel: tunnel through firewalls"
        severity = "high"
        mitre = "T1572,T1090.001"
        reference = "https://github.com/jpillora/chisel"
    strings:
        $main = "path\tgithub.com/jpillora/chisel" ascii
        $pkg = "github.com/jpillora/chisel/" ascii
        $s1 = "chisel-socks-udp-v1" ascii
        $s2 = "Invalid chisel key: %s" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_FRP
{
    meta:
        description = "frp: makes internal services reachable from the internet"
        severity = "medium"
        mitre = "T1572,T1090"
        reference = "https://github.com/fatedier/frp"
    strings:
        $main = "path\tgithub.com/fatedier/frp" ascii
        $pkg = "github.com/fatedier/frp/" ascii
        $s1 = "frpc is the client of frp" ascii
        $s2 = "frps is the server of frp" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_Gost
{
    meta:
        description = "gost: tunnel and proxy"
        severity = "medium"
        mitre = "T1572,T1090"
        reference = "https://github.com/ginuerzh/gost"
    strings:
        $main = "path\tgithub.com/ginuerzh/gost" ascii
        $pkg = "github.com/ginuerzh/gost/" ascii
        $s1 = "github.com/go-gost/relay" ascii
        $s2 = "path\tgithub.com/go-gost/gost" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_Ligolo
{
    meta:
        description = "ligolo-ng: opens the internal network to an outsider"
        severity = "high"
        mitre = "T1572,T1090.001"
        reference = "https://github.com/nicocha30/ligolo-ng"
    strings:
        $main = "path\tgithub.com/nicocha30/ligolo-ng" ascii
        $pkg = "github.com/nicocha30/ligolo-ng/" ascii
        $s1 = "github.com/nicocha30/gvisor-ligolo" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20 or any of ($s*))
}

rule PERCH_Tool_Revsocks
{
    meta:
        description = "revsocks: opens the internal network to an outsider"
        severity = "high"
        mitre = "T1572,T1090.001"
        reference = "https://github.com/kost/revsocks"
    strings:
        $a = "revsocks - reverse socks5 server/client" ascii
        $b = ".revsocks-autocert" ascii
        $c = "path\tgithub.com/kost/revsocks" ascii
    condition:
        any of them
}

rule PERCH_Tool_MicroSocks
{
    meta:
        description = "MicroSocks: small proxy that forwards the traffic of others"
        severity = "medium"
        mitre = "T1090.001"
        reference = "https://github.com/rofl0r/microsocks"
    strings:
        $a = "MicroSocks SOCKS5 Server" ascii
        $b = "usage: microsocks -1 -q" ascii
    condition:
        any of them
}

rule PERCH_Tool_Rathole
{
    meta:
        description = "rathole: makes internal services reachable from the internet"
        severity = "medium"
        mitre = "T1572,T1090"
        reference = "https://github.com/rathole-org/rathole"
    strings:
        $a = "rathole::" ascii
        $b = "Please update `rathole`" ascii
        $c = "Please re-compile rathole" ascii
        $d = "not compiled in this binary. Please re-compile" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule PERCH_Tool_Bore
{
    meta:
        description = "bore: makes internal services reachable from the internet"
        severity = "medium"
        mitre = "T1572"
        reference = "https://github.com/ekzhang/bore"
    strings:
        $a = "bore_cli" ascii
        $b = "BORE_SECRET" ascii
        $c = "BORE_MIN_PORT" ascii
        $d = "BORE_LOCAL_PORT" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule PERCH_Tool_Sshuttle
{
    meta:
        description = "sshuttle: sends all traffic through another machine"
        severity = "medium"
        mitre = "T1572,T1090"
        reference = "https://github.com/sshuttle/sshuttle"
    strings:
        $a = "from sshuttle.cmdline import main" ascii
        $b = "sshuttle.ssnet" ascii
        $c = "sshuttle.server" ascii
    condition:
        $a or ($b and $c)
}

rule PERCH_Tool_Iodine
{
    meta:
        description = "iodine: hides a network connection in DNS queries"
        severity = "high"
        mitre = "T1071.004,T1572"
        reference = "https://github.com/yarrick/iodine"
    strings:
        $a = "iodine IP over DNS tunneling" ascii
        $b = "BADIP: Server rejected sender IP address" ascii
        // Test pattern that client and server send each other
        $codec = { 00 00 00 00 FF FF FF FF 55 55 55 55 AA AA AA AA 81 63 C8 D2 C7 7C B2 17 5F 4F CE C9 49 2D 52 21 }
    condition:
        any of them
}

rule PERCH_Tool_Dnscat2
{
    meta:
        description = "dnscat2: remote control hidden in DNS queries"
        severity = "critical"
        mitre = "T1071.004,T1572"
        reference = "https://github.com/iagox86/dnscat2"
    strings:
        $a = "Check if there's a dnscat2 server listening" ascii nocase
        $b = "dnscat2" ascii
        $c = "domain=skullseclabs.org" ascii
        $d = "Creating a exec('%s') session!" ascii
        $e = "Starting Dnscat2 DNS server" ascii
        $f = "Creating a command session!" ascii
        $g = "tunnel_drivers/driver_dns" ascii
        $h = "tunnel_drivers/tunnel_drivers" ascii
    condition:
        $c or $d or $e or ($g and $h) or ($b and ($a or $f))
}

rule PERCH_Tool_Dns2tcp
{
    meta:
        description = "dns2tcp: hides a network connection in DNS queries"
        severity = "high"
        mitre = "T1071.004,T1572"
        reference = "https://github.com/alex-sector/dns2tcp"
    strings:
        $a = "Configuration of dns2tcp" ascii
        $b = "dns2tcprc" ascii
        $c = "dns2tcpdrc" ascii
        $d = "dns2tcp v" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_Tool_PingTunnel
{
    meta:
        description = "ptunnel: hides a network connection in pings"
        severity = "high"
        mitre = "T1095,T1572"
        reference = "https://github.com/utoni/ptunnel-ng"
    strings:
        $a = "Set ptunnel magic hexadecimal number" ascii
        $b = "ptunnel is exiting." ascii
        $c = "ptunnel-ng" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_Tool_Udp2raw
{
    meta:
        description = "udp2raw: disguises traffic to get it past a firewall"
        severity = "high"
        mitre = "T1095,T1572"
        reference = "https://github.com/wangyu-/udp2raw"
    strings:
        $a = "udp2rawDwrW_" ascii
        $b = "udp2raw_salt1" ascii
        $c = "udp2raw-tunnel" ascii
    condition:
        any of them
}

rule PERCH_Tool_GSocket
{
    meta:
        description = "gs-netcat (gsocket): back door that needs no open port"
        severity = "critical"
        mitre = "T1572,T1573,T1090.002"
        reference = "https://github.com/hackerschoice/gsocket"
    strings:
        $a = "gs.thc.org" ascii
        $b = "GSOCKET_ARGS" ascii
        $c = "GSOCKET_SECRET" ascii
        $d = "GSOCKET_NO_GREETINGS" ascii
        $e = "hackerschoice/gsocket" ascii
        $f = "GS_HIJACK_PORTS" ascii
    condition:
        2 of them
}

rule PERCH_Tool_ProxyChains
{
    meta:
        description = "ProxyChains: sends a program's traffic through other machines"
        severity = "medium"
        mitre = "T1090.003,T1090.002"
        reference = "https://github.com/rofl0r/proxychains-ng"
    strings:
        $a = "[ProxyList]" ascii
        $b = "proxychains.conf" ascii
        $c = "PROXYCHAINS_CONF_FILE" ascii
        $d = "PROXYCHAINS_QUIET_MODE" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule PERCH_Tool_Masscan
{
    meta:
        description = "masscan: scans whole networks for open ports"
        severity = "high"
        mitre = "T1046"
        reference = "https://github.com/robertdavidgraham/masscan"
    strings:
        $ua1 = "ivre-masscan/1." ascii
        $ua2 = "UPnP/1.1 masscan/1.x" ascii
        $a = "masscan -p80,8000-8100 10.0.0.0/8 --rate=" ascii
        $b = "github.com/robertdavidgraham/masscan" ascii
    condition:
        any of them
}

rule PERCH_Tool_ZMap
{
    meta:
        description = "ZMap: scans the internet for open ports"
        severity = "high"
        mitre = "T1046"
        reference = "https://github.com/zmap/zmap"
    strings:
        $a = "zmap main thread started" ascii
        $b = "/etc/zmap/blocklist.conf" ascii
        $c = "/etc/zmap/blacklist.conf" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_Tool_PNScan
{
    meta:
        description = "pnscan: scans networks for open ports; often used by worms"
        severity = "high"
        mitre = "T1046"
        reference = "https://github.com/ptrrkssn/pnscan"
    strings:
        $a = "[PNScan, version %s" ascii
        $b = "Hex coded request string to send." ascii
        $c = "Hex coded response string to look for." ascii
    condition:
        $a or ($b and $c)
}

rule PERCH_Tool_RustScan
{
    meta:
        description = "RustScan: scans machines for open ports"
        severity = "medium"
        mitre = "T1046"
        reference = "https://github.com/bee-san/RustScan"
    strings:
        $a = "github.com/RustScan" ascii nocase
        $b = ".rustscan.toml" ascii
        $c = "rustscan::" ascii
        $d = "rustscan --scripts" ascii
    condition:
        uint32(0) == 0x464c457f and 2 of them
}

rule PERCH_Tool_Naabu
{
    meta:
        description = "naabu: scans machines for open ports"
        severity = "medium"
        mitre = "T1046"
        reference = "https://github.com/projectdiscovery/naabu"
    strings:
        $main = "path\tgithub.com/projectdiscovery/naabu" ascii
        $pkg = "github.com/projectdiscovery/naabu/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 40)
}

rule PERCH_Tool_Nuclei
{
    meta:
        description = "nuclei: searches websites for security holes"
        severity = "high"
        mitre = "T1046"
        reference = "https://github.com/projectdiscovery/nuclei"
    strings:
        $main = "path\tgithub.com/projectdiscovery/nuclei" ascii
        $pkg = "github.com/projectdiscovery/nuclei/" ascii
        $s1 = "Mozilla/5.0 (compatible; Nuclei)" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 40 or any of ($s*))
}

rule PERCH_Tool_Nikto
{
    meta:
        description = "Nikto: searches web servers for security holes"
        severity = "high"
        mitre = "T1046"
        reference = "https://github.com/sullo/nikto"
    strings:
        $a = "nikto_core.plugin" ascii
        $b = "Copyright (C) 2001 Chris Sullo" ascii
    condition:
        any of them
}

rule PERCH_Tool_Sqlmap
{
    meta:
        description = "sqlmap: breaks into databases behind websites"
        severity = "high"
        mitre = "T1190,T1213.006"
        reference = "https://github.com/sqlmapproject/sqlmap"
    strings:
        $a = "sqlmap developers (https://sqlmap.org)" ascii
        $b = "from lib.controller.controller import start" ascii
        $c = "sqlmapproject" ascii
        $d = "sqlmap.org" ascii
    condition:
        $a or 2 of them
}

rule PERCH_Tool_Gobuster
{
    meta:
        description = "gobuster: guesses hidden pages of websites"
        severity = "medium"
        mitre = "T1046"
        reference = "https://github.com/OJ/gobuster"
    strings:
        $main = "path\tgithub.com/OJ/gobuster" ascii
        $pkg = "github.com/OJ/gobuster/" ascii
        $s1 = "libgobuster.DefaultUserAgent" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 10 or any of ($s*))
}

rule PERCH_Tool_Ffuf
{
    meta:
        description = "ffuf: guesses hidden pages of websites"
        severity = "medium"
        mitre = "T1046"
        reference = "https://github.com/ffuf/ffuf"
    strings:
        $main = "path\tgithub.com/ffuf/ffuf" ascii
        $pkg = "github.com/ffuf/ffuf/" ascii
        $s1 = "Fuzz Faster U Fool" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 10 or any of ($s*))
}

rule PERCH_Tool_Git_Dumper
{
    meta:
        description = "git-dumper or GitTools: copies the source code of websites"
        severity = "high"
        mitre = "T1213"
        reference = "https://github.com/internetwache/GitTools"
    strings:
        $a = "from git_dumper import main" ascii
        $b = "Dump a git repository from a website." ascii
        $c = "@gehaxelt from @internetwache" ascii
        $d = "[-] /$GITDIR/ missing in url" ascii
    condition:
        any of them
}

rule PERCH_Tool_TruffleHog
{
    meta:
        description = "TruffleHog: searches files and code for passwords; also used by malware"
        severity = "medium"
        mitre = "T1552.001"
        reference = "https://github.com/trufflesecurity/trufflehog"
    strings:
        $main = "path\tgithub.com/trufflesecurity/trufflehog" ascii
        $pkg = "github.com/trufflesecurity/trufflehog/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 40)
}

rule PERCH_Tool_Gitleaks
{
    meta:
        description = "Gitleaks: searches code for passwords"
        severity = "low"
        mitre = "T1552.001"
        reference = "https://github.com/zricethezav/gitleaks"
    strings:
        $main = "path\tgithub.com/zricethezav/gitleaks" ascii
        $pkg = "github.com/zricethezav/gitleaks/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20)
}

rule PERCH_Tool_Steghide
{
    meta:
        description = "steghide or stegseek: hides data in pictures and finds it"
        severity = "medium"
        mitre = "T1027.003"
        reference = "https://github.com/StegHigh/steghide"
    strings:
        $a = "steghide --help" ascii
        $b = "Steghide has to exit now. Sorry." ascii
        $c = "Stegseek has to exit now. Sorry." ascii
        $d = "stegseek --help" ascii
        $e = "steghide version " ascii
    condition:
        any of them
}

rule PERCH_Tool_OutGuess
{
    meta:
        description = "OutGuess: hides data in pictures"
        severity = "medium"
        mitre = "T1027.003"
        reference = "https://github.com/resurrecting-open-source-projects/outguess"
    strings:
        $a = "steg_embed: message larger than correctable size" ascii
        $b = "steg_embed: not enough bits in bitmap for embedding" ascii
    condition:
        any of them
}

rule PERCH_Tool_Cloakify
{
    meta:
        description = "Cloakify: disguises stolen data as harmless text"
        severity = "high"
        mitre = "T1027.013,T1132.002,T1048"
        reference = "https://github.com/TryCatchHCF/Cloakify"
    strings:
        $a = "cloakify.py <payloadFilename> <cipherFilename>" ascii
        $b = "TryCatchHCF/Cloakify" ascii
    condition:
        any of ($a,$b)
}

rule PERCH_Tool_Slowloris
{
    meta:
        description = "Slowloris: blocks web servers with unfinished requests"
        severity = "high"
        mitre = "T1499.002"
        reference = "https://github.com/gkbrk/slowloris"
    strings:
        $a = "Slowloris, low bandwidth stress test tool for websites" ascii
        $b = "from slowloris import main" ascii
        $c = "slowhttptest-ng/" ascii
        $d = "Error in Slowloris iteration" ascii
    condition:
        any of them
}

rule PERCH_Tool_SlowHTTPTest
{
    meta:
        description = "slowhttptest: blocks web servers with slow requests"
        severity = "medium"
        mitre = "T1499.002"
        reference = "https://github.com/shekyan/slowhttptest"
    strings:
        $a = "github.com/shekyan/slowhttptest" ascii
        $b = "slowhttptest-ng" ascii
        $c = "slowhttptest [options" ascii
    condition:
        any of them
}

rule PERCH_Tool_GoldenEye_HULK
{
    meta:
        description = "GoldenEye or HULK: overloads websites"
        severity = "high"
        mitre = "T1499.002,T1498.001"
        reference = "https://github.com/jseidl/GoldenEye"
    strings:
        $a = "by Jan Seidl <jseidl@wroot.org>" ascii
        $b = "GoldenEye strikes" ascii
        $c = "HULK Attack Started --" ascii
        $d = "HULK Attack Finished --" ascii
    condition:
        any of them
}

rule PERCH_Tool_MHDDoS
{
    meta:
        description = "MHDDoS: overloads websites and servers"
        severity = "critical"
        mitre = "T1498.001,T1498.002,T1499.002"
        reference = "https://github.com/MatrixTM/MHDDoS"
    strings:
        $ua = "{\"User-Agent\": \"MHDDoS\"}" ascii
        $a = "MHProDev/MHDDoS" ascii
        $b = "MatrixTM/MHDDoS" ascii
        $c = "MHDDoS" ascii
    condition:
        $ua or $a or $b or #c > 3
}

rule PERCH_Tool_UFONet
{
    meta:
        description = "UFONet: overloads websites with the help of others"
        severity = "critical"
        mitre = "T1498.001,T1498.002,T1499.002"
        reference = "https://github.com/epsylon/ufonet"
    strings:
        $ua = /Mozilla\/5\.0 \(?UFONet-[A-Z]/ ascii
        $a = "UFONet - Denial of Service Toolkit" ascii
        $b = "from core.main import UFONet" ascii
        $c = "Welcome to UFONet mothership!" ascii
    condition:
        any of them
}

rule PERCH_Tool_Hping
{
    meta:
        description = "hping3: sends forged packets, for example to overload a machine"
        severity = "medium"
        mitre = "T1498.001,T1046"
        reference = "https://github.com/antirez/hping"
    strings:
        $a = "usage: hping3 host [options]" ascii
        $c = "hping in flood mode, no replies will be shown" ascii
    condition:
        any of ($a,$c)
}

rule PERCH_Tool_Swaks
{
    meta:
        description = "swaks: sends mail with any sender"
        severity = "low"
        mitre = "T1684.002,T1071.003"
        reference = "https://github.com/jetmore/swaks"
    strings:
        $a = "updates-swaks@jetmore.net" ascii
        $b = "John Jetmore <jj33@pobox.com>" ascii
    condition:
        any of them
}

rule PERCH_Tool_Espoofer
{
    meta:
        description = "espoofer: sends mail in the name of others"
        severity = "high"
        mitre = "T1684.002"
        reference = "https://github.com/chenjj/espoofer"
    strings:
        $a = "from exploits_builder import ExploitsBuilder" ascii
        $b = "espoofer" ascii
        $c = "from testcases import test_cases" ascii
    condition:
        $a or ($b and $c)
}

rule PERCH_Tool_Gophish
{
    meta:
        description = "Gophish: sends fake messages to collect passwords"
        severity = "high"
        mitre = "T1566.002"
        reference = "https://github.com/gophish/gophish"
    strings:
        $main = "path\tgithub.com/gophish/gophish" ascii
        $pkg = "github.com/gophish/gophish/" ascii
    condition:
        uint32(0) == 0x464c457f and ($main or #pkg > 20)
}

rule PERCH_Tool_King_Phisher
{
    meta:
        description = "King Phisher: sends fake messages to collect passwords"
        severity = "high"
        mitre = "T1566.002"
        reference = "https://github.com/rsmusllp/king-phisher"
    strings:
        $a = "from king_phisher import startup" ascii
        $b = "King Phisher Client" ascii
        $c = "King Phisher Server" ascii
    condition:
        any of them
}

rule PERCH_Tool_Knockd
{
    meta:
        description = "knockd or fwknop: opens a port only after a secret signal"
        severity = "medium"
        mitre = "T1205.001"
        reference = "https://github.com/jvinet/knock"
    strings:
        $a = "too many ports in knock sequence" ascii
        $b = "has an empty knock sequence" ascii
        $c = "fwknop client %s, FKO protocol version %s" ascii
        $d = "FKO protocol version" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

rule PERCH_Tool_Reptyr
{
    meta:
        description = "reptyr: pulls a running program into another terminal"
        severity = "medium"
        mitre = "T1563,T1055.008"
        reference = "https://github.com/nelhage/reptyr"
    strings:
        $a = "This is reptyr version %s." ascii
        $b = "/tmp/reptyr.XXXXXX" ascii
        $c = "REPTYR_PTY" ascii
    condition:
        uint32(0) == 0x464c457f and any of them
}

