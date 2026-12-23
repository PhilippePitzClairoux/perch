/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Shared definitions between the eBPF programs and the Go userspace.
 * bpf2go generates matching Go structs from these (see internal/probe/gen.go),
 * so any change here is picked up by `go generate`.
 */
#ifndef __PERCH_H
#define __PERCH_H

#define TASK_COMM_LEN   16
#define PATH_LEN        256
#define ARGS_LEN        1024
#define SYSCALL_STR_LEN 128
#define SYSCALL_STRS    4
#define MODULE_NAME_BUF 64
#define MAX_SYSCALLS    512

enum event_type {
	EVENT_EXEC    = 1,
	EVENT_EXIT    = 2,
	EVENT_FORK    = 3,
	EVENT_SYSCALL = 4,
	EVENT_NET     = 5,
	EVENT_FILE    = 6,
	EVENT_ENFORCE = 7, /* from enforce.bpf.c: an LSM hook denied something */
	EVENT_SYSRET  = 8, /* return of a syscall reported before             */
	EVENT_MODULE  = 9, /* module file found, or module accepted           */
	EVENT_SECURITY = 10, /* see enum security_op                          */
	EVENT_BPF     = 11, /* what a reported bpf() call is about            */
	EVENT_DNS     = 12, /* part of a DNS lookup, see enum dns_kind        */
};

enum net_dir {
	NET_CONNECT = 1, /* outbound TCP connect            */
	NET_ACCEPT  = 2, /* inbound TCP connection accepted */
	NET_LISTEN  = 3, /* socket moved to LISTEN          */
	NET_UDP     = 4, /* UDP datagram sent (deduped)     */
};

/* Flags stored per syscall number in the syscall_watch map (set from Go). */
enum watch_flags {
	WATCH_EMIT = 1 << 0, /* emit an EVENT_SYSCALL with raw args        */
	/*
	 * Emit only when the target pid argument names the monitor itself (or
	 * is -1, "every process"). Lets frequent syscalls such as kill() be
	 * watched for attacks on perch without shipping every call.
	 */
	WATCH_SELF0 = 1 << 3, /* target pid in arg0 */
	WATCH_SELF1 = 1 << 4, /* target pid in arg1 */
	WATCH_FD0   = 1 << 5, /* copy the name of the file open as arg0 */
	WATCH_STR   = 1 << 8, /* << i: copy arg i as a user string      */
};

/*
 * Path-taking syscalls checked against sensitive_paths, keyed by syscall
 * number in the file_ops map (filled from Go). Argument indexes are 0-5,
 * ARG_NONE when absent.
 */
#define ARG_NONE 0xff

enum file_op_kind {
	FOP_OPEN     = 1, /* write intent from flags_arg                      */
	FOP_OPEN_HOW = 2, /* openat2: flags are the first u64 of *flags_arg    */
	FOP_MODIFY   = 3, /* always a modification (unlink, rename, chmod...) */
};

struct file_op {
	__u8 kind;
	__u8 path_arg;  /* path checked against the prefixes                 */
	__u8 path2_arg; /* second path (rename/link destination), also checked */
	__u8 flags_arg;
	__u8 mode_arg;
	__u8 _pad[3];
};

/* What a file_event reports. FILE_CALL is a syscall as it was made: the paths
 * are the caller's, and it may fail. The others come from inside the kernel,
 * with the path of the file that was really reached. */
enum file_hook {
	FILE_CALL     = 0,
	FILE_OPEN     = 1,
	FILE_UNLINK   = 2,
	FILE_RENAME   = 3,
	FILE_CHMOD    = 4,
	FILE_CHOWN    = 5,
	FILE_TRUNCATE = 6,
	FILE_UTIMES   = 7,
	FILE_LINK     = 8,
	FILE_SYMLINK  = 9,
	FILE_MKNOD    = 10,
	FILE_XATTR    = 11,
};

/* Value stored per prefix in the sensitive_paths map (set from Go). */
enum path_mode {
	PATH_ANY   = 1 << 0, /* report any open           */
	PATH_WRITE = 1 << 1, /* report opens for writing  */
	PATH_SOCKET = 1 << 2, /* report connections to the unix socket */
};

struct event_hdr {
	__u32 type;
	__u32 pid;  /* tgid */
	__u32 tid;
	__u32 ppid; /* parent tgid */
	__u32 uid;  /* real uid */
	__u32 euid; /* effective uid */
	__u64 ts_ns;      /* CLOCK_BOOTTIME */
	__u64 cgroup_id;
	char  comm[TASK_COMM_LEN];
};

struct exec_event {
	struct event_hdr hdr;
	__u32 args_len;  /* bytes valid in args (NUL separated argv) */
	__u32 args_trunc;
	char  filename[PATH_LEN];
	char  args[ARGS_LEN];
};

struct exit_event {
	struct event_hdr hdr;
	__s32 exit_code;
	__u32 signal;
};

struct fork_event {
	struct event_hdr hdr; /* describes the child; ppid is the forking process */
};

/* String arguments copied from a call. */
struct arg_strs {
	__u8 read; /* bit i: argument i was copied */
	__u8 _pad[7];
	char str[SYSCALL_STRS][SYSCALL_STR_LEN]; /* in argument order */
};

struct syscall_event {
	struct event_hdr hdr;
	__u64 nr;
	__u64 args[6];
	struct arg_strs strs;
};

/* Sent when a call reported by a syscall_event or file_event returns. */
struct sysret_event {
	struct event_hdr hdr;
	__u64 nr;
	__s64 ret;
	struct arg_strs strs; /* those that could not be read on entry */
};

/* From the file being read (path) or the module being accepted (name). */
struct module_event {
	struct event_hdr hdr;
	char name[MODULE_NAME_BUF];
	char path[PATH_LEN];
};

struct bpf_event {
	struct event_hdr hdr;
	__u32 cmd;
	__u32 type;     /* program or map type */
	char  name[64]; /* of the program or map, or the path of a pin */
};

enum security_op {
	SEC_PROCESS_ACCESS = 1, /* full access to the memory of another process */
	SEC_DEVICE_OPEN    = 2, /* open of a disk or of physical memory */
	SEC_RAW_SOCKET     = 3, /* packet or raw socket */
	SEC_SOCKET_ACCESS  = 4, /* connection to a PATH_SOCKET */
	SEC_USERNS_CREATE  = 5,
};

struct security_event {
	struct event_hdr hdr;
	__u32 op;
	__u32 nr;       /* syscall */
	__u32 target;   /* pid, for PROCESS_ACCESS */
	__s32 flags;    /* open flags, for DEVICE_OPEN */
	__u32 a, b, c;  /* device: major, minor, 1 if a disk; socket: family, type, protocol */
	char  target_comm[TASK_COMM_LEN];
	char  object[PATH_LEN]; /* device or socket path */
};

struct net_event {
	struct event_hdr hdr;
	__u16 family;
	__u16 protocol;
	__u16 sport;
	__u16 dport;
	__u8  dir;
	__u8  _pad[7];
	__u8  saddr[16];
	__u8  daddr[16];
};

enum dns_kind {
	DNS_SENT     = 1, /* message sent to port 53                       */
	DNS_RECEIVED = 2, /* message received from port 53                 */
	DNS_LOOKUP   = 3, /* getaddrinfo() called; data is the name        */
	DNS_RESOLVED = 4, /* it returned; data is an array of dns_addr     */
};

#define DNS_DATA_LEN 1024
#define DNS_ADDRS    16

struct dns_addr {
	__u16 family;
	__u8  addr[16];
};

struct dns_event {
	struct event_hdr hdr;
	__u8  kind;
	__u8  protocol;
	__u16 family;     /* of server */
	__s32 status;     /* what getaddrinfo() returned */
	__u32 len;        /* bytes valid in data; the rest was cut off */
	__u8  server[16];
	__u8  data[DNS_DATA_LEN]; /* over TCP, may start with the length */
};

struct file_event {
	struct event_hdr hdr;
	__u32 nr;
	__s32 flags;
	__u32 mode;
	__u32 modify; /* 1 for FOP_MODIFY syscalls */
	__u32 hook;   /* enum file_hook */
	__u32 awaits; /* 1 if a sysret_event follows */
	__u64 args[6];
	char  path[PATH_LEN];
	char  path2[PATH_LEN];
};

/* Actions of enforce.bpf.c. */
enum enforce_action {
	DENY_EXEC   = 1, /* exec of a blocked image          */
	DENY_MMAP   = 2, /* PROT_EXEC mapping of a blocked image */
	DENY_SIGNAL = 3, /* signal to the protected monitor   */
	DENY_PTRACE = 4, /* ptrace of the protected monitor   */
	DENY_WRITE  = 5, /* write/unlink/rename of a protected file */
	DENY_OPEN   = 6, /* open of a blocked file (fallback when mmap_file cannot attach) */
};

struct enforce_event {
	struct event_hdr hdr;
	__u32 action;
	__u32 arg;    /* signal number, ptrace mode, ...           */
	__u64 dev;    /* inode of the blocked / protected file      */
	__u64 ino;
	__u32 target; /* pid that was signalled / traced            */
	__u32 _pad;
	char  name[PATH_LEN]; /* exec filename, or file basename    */
};

/* Key of the blocked_inodes / protected_inodes maps. dev is the kernel's
 * internal encoding: major << 20 | minor. */
struct inode_key {
	__u64 dev;
	__u64 ino;
};

#endif /* __PERCH_H */
