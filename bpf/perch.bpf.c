// SPDX-License-Identifier: GPL-2.0
/*
 * perch - eBPF sensors for process, syscall and network telemetry.
 *
 * The kernel side is deliberately dumb: it collects and lightly filters
 * events, then ships them to userspace through a ring buffer. All detection
 * logic lives in Go.
 *
 * Probes:
 *   tp_btf     sched_process_exec         -> EVENT_EXEC
 *   tp_btf     sched_process_exit         -> EVENT_EXIT
 *   tp_btf     sched_process_fork         -> EVENT_FORK
 *   tp_btf     sys_enter                  -> syscall counters, EVENT_SYSCALL,
 *                                            EVENT_FILE (attempts, by the path
 *                                            the caller gave)
 *   tp_btf     sys_exit                   -> EVENT_SYSRET, for reported calls
 *   lsm        file_open, path_*,         -> EVENT_FILE (by the path the kernel
 *              inode_set*                    resolved it to)
 *   fentry     vfs_utimes                 -> EVENT_FILE
 *   lsm        file_open (devices), ptrace_access_check, socket_create,
 *              unix_stream_connect, userns_create -> EVENT_SECURITY
 *   lsm        bpf                        -> EVENT_BPF, for reported calls
 *   lsm        kernel_read_file           -> EVENT_MODULE
 *   raw_tp     module_load                -> EVENT_MODULE
 *   kprobe     tcp_connect                -> EVENT_NET (connect)
 *   kretprobe  inet_csk_accept            -> EVENT_NET (accept)
 *   lsm        socket_listen              -> EVENT_NET (listen)
 *   kprobe     udp_sendmsg/udpv6_sendmsg  -> EVENT_NET (udp, deduped)
 *   fentry     udp(v6)_sendmsg, tcp_sendmsg -> EVENT_DNS
 *   fexit      udp(v6)_recvmsg, tcp_recvmsg -> EVENT_DNS
 *   uprobe     getaddrinfo (libc)         -> EVENT_DNS
 *
 * Without the BPF LSM, the lsm hooks are replaced by fentry on the kernel
 * functions that call the LSMs, and by a kprobe on inet_listen.
 */
#include "common.h"
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define AF_INET  2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

#define UDP_DEDUP_NS (5ULL * 1000 * 1000 * 1000)

/* Force bpf2go to emit Go types for these. */
const struct exec_event *unused_exec __attribute__((unused));
const struct exit_event *unused_exit __attribute__((unused));
const struct fork_event *unused_fork __attribute__((unused));
const struct syscall_event *unused_syscall __attribute__((unused));
const struct net_event *unused_net __attribute__((unused));
const struct sysret_event *unused_sysret __attribute__((unused));
const struct module_event *unused_module __attribute__((unused));
const struct file_event *unused_file __attribute__((unused));
const enum event_type *unused_event_type __attribute__((unused));
const enum net_dir *unused_net_dir __attribute__((unused));
const enum watch_flags *unused_watch_flags __attribute__((unused));
const enum path_mode *unused_path_mode __attribute__((unused));
const enum file_op_kind *unused_file_op_kind __attribute__((unused));
const struct file_op *unused_file_op __attribute__((unused));
const enum file_hook *unused_file_hook __attribute__((unused));
const enum security_op *unused_security_op __attribute__((unused));
const struct security_event *unused_security_event __attribute__((unused));
const struct bpf_event *unused_bpf_event __attribute__((unused));
const struct dns_event *unused_dns_event __attribute__((unused));
const struct dns_addr *unused_dns_addr __attribute__((unused));
const enum dns_kind *unused_dns_kind __attribute__((unused));

/* ------------------------------------------------------------------ maps */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 * 1024 * 1024);
} events SEC(".maps");

/* syscall nr -> watch_flags. Populated by userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u32);
} syscall_watch SEC(".maps");

/* syscall nr -> invocation count (system wide). */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u64);
} syscall_counts SEC(".maps");

/* tgid -> syscall count. Entries removed on process exit. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, __u32);
	__type(value, __u64);
} proc_syscalls SEC(".maps");

/* Path prefixes considered sensitive (LPM trie over the path bytes). */
struct path_key {
	__u32 prefixlen; /* in bits */
	char  path[PATH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct path_key);
	__type(value, __u8);
} sensitive_paths SEC(".maps");

/* syscall nr -> how to find its path arguments. Populated by userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, struct file_op);
} file_ops SEC(".maps");

/* i386 syscall nr -> x86_64 nr, for calls through int 0x80 and 32-bit
 * programs. 0 if perch has no use for the call. Populated by userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALLS);
	__type(key, __u32);
	__type(value, __u32);
} compat_nr SEC(".maps");

/* Per-cpu scratch for building LPM keys (too large for the stack budget):
 * slot 0 for the first path argument, slot 1 for the second. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct path_key);
} path_scratch SEC(".maps");

struct reported_call {
	__u32 nr;
	__u32 missing; /* string arguments not in memory on entry, bit i for i */
};

#define RETRY_PATH (1U << 31) /* in missing: a path argument was not either */

/* Threads inside a call that was reported, so that its return is too. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); /* global tgid<<32 | tid */
	__type(value, struct reported_call);
} reported_calls SEC(".maps");

/* UDP flow dedup: (tgid, dport, daddr) -> last emit ts. */
struct udp_key {
	__u32 tgid;
	__u16 dport;
	__u16 family;
	__u8  daddr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct udp_key);
	__type(value, __u64);
} udp_seen SEC(".maps");

/* --------------------------------------------------------------- helpers */

static __always_inline int fill_sock(struct net_event *e, struct sock *sk)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	e->family = family;
	e->sport  = BPF_CORE_READ(sk, __sk_common.skc_num);
	e->dport  = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));

	if (family == AF_INET) {
		bpf_core_read(e->saddr, 4, &sk->__sk_common.skc_rcv_saddr);
		bpf_core_read(e->daddr, 4, &sk->__sk_common.skc_daddr);
	} else if (family == AF_INET6) {
		bpf_core_read(e->saddr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
		bpf_core_read(e->daddr, 16, &sk->__sk_common.skc_v6_daddr);
	} else {
		return -1;
	}
	return 0;
}

static __always_inline int emit_sock(struct sock *sk, __u8 dir, __u16 proto)
{
	struct net_event *e;

	if (!sk || skip_current())
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}

	__builtin_memset(e, 0, sizeof(*e));
	fill_hdr(&e->hdr, EVENT_NET);
	e->dir      = dir;
	e->protocol = proto;
	if (fill_sock(e, sk) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ------------------------------------------------------ process lifecycle */

SEC("tp_btf/sched_process_exec")
int BPF_PROG(handle_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *bprm)
{
	struct exec_event *e;
	unsigned long arg_start, arg_end, len;

	if (!(current_pid_tgid() >> 32))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}

	fill_hdr(&e->hdr, EVENT_EXEC);

	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), BPF_CORE_READ(bprm, filename));

	/* argv lives in the (new) mm between arg_start and arg_end. */
	arg_start = BPF_CORE_READ(task, mm, arg_start);
	arg_end   = BPF_CORE_READ(task, mm, arg_end);
	len = arg_end - arg_start;
	e->args_trunc = 0;
	if (len > ARGS_LEN) {
		len = ARGS_LEN;
		e->args_trunc = 1;
	}
	if (bpf_probe_read_user(e->args, len, (void *)arg_start) < 0)
		len = 0;
	e->args_len = len;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_exit, struct task_struct *task)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u32 tgid = id >> 32;
	struct exit_event *e;
	int code;

	/* Only report whole-process exits, not individual threads. */
	if (tgid != (__u32)id)
		return 0;
	tgid = current_pid_tgid() >> 32;
	if (!tgid)
		return 0;

	bpf_map_delete_elem(&proc_syscalls, &tgid);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}

	fill_hdr(&e->hdr, EVENT_EXIT);
	code = BPF_CORE_READ(task, exit_code);
	e->exit_code = (code >> 8) & 0xff;
	e->signal    = code & 0x7f;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
	struct fork_event *e;
	__u32 child_tgid;

	/* Skip thread creation: a new process has pid == tgid. */
	if (child->pid != child->tgid)
		return 0;
	child_tgid = task_tgid_ns(child);
	if (!child_tgid || !(current_pid_tgid() >> 32))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}

	fill_hdr(&e->hdr, EVENT_FORK);
	e->hdr.ppid = e->hdr.pid; /* current is the parent */
	e->hdr.pid  = child_tgid;
	e->hdr.tid  = task_pid_ns(child);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* --------------------------------------------------------------- syscalls */

#define O_WRONLY 01
#define O_RDWR   02
#define O_CREAT  0100
#define O_TRUNC  01000

#define TS_COMPAT 0x0002

/* True during a syscall with the i386 numbers and registers. */
static __always_inline bool in_compat_call(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();

	return BPF_CORE_READ(t, thread_info.status) & TS_COMPAT;
}

/* Turns an i386 syscall number into ours. False if there is none. */
static __always_inline bool native_nr(__u32 *nr)
{
	__u32 *n = bpf_map_lookup_elem(&compat_nr, nr);

	if (!n || !*n)
		return false;
	*nr = *n;
	return true;
}

static __always_inline __u64 sys_arg(struct pt_regs *regs, __u8 i, bool compat)
{
	if (compat) {
		switch (i) {
		case 0: return (__u32)BPF_CORE_READ(regs, bx);
		case 1: return (__u32)BPF_CORE_READ(regs, cx);
		case 2: return (__u32)BPF_CORE_READ(regs, dx);
		case 3: return (__u32)BPF_CORE_READ(regs, si);
		case 4: return (__u32)BPF_CORE_READ(regs, di);
		case 5: return (__u32)BPF_CORE_READ(regs, bp);
		}
		return 0;
	}
	switch (i) {
	case 0: return PT_REGS_PARM1_CORE_SYSCALL(regs);
	case 1: return PT_REGS_PARM2_CORE_SYSCALL(regs);
	case 2: return PT_REGS_PARM3_CORE_SYSCALL(regs);
	case 3: return PT_REGS_PARM4_CORE_SYSCALL(regs);
	case 4: return PT_REGS_PARM5_CORE_SYSCALL(regs);
	case 5: return PT_REGS_PARM6_CORE_SYSCALL(regs);
	}
	return 0;
}

static __always_inline void await_return(__u32 nr, __u32 missing)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct reported_call call = { .nr = nr, .missing = missing };

	bpf_map_update_elem(&reported_calls, &id, &call, BPF_ANY);
}

/* Copies the name (not the path) of the file open as fd in current. Returns
 * the length as bpf_probe_read_kernel_str does. */
static __always_inline long fd_name(char *dst, __u32 size, __u32 fd)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct fdtable *fdt = BPF_CORE_READ(task, files, fdt);
	struct file **fds = BPF_CORE_READ(fdt, fd);
	struct file *file = 0;

	if (fd >= BPF_CORE_READ(fdt, max_fds))
		return -1;
	bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]);
	if (!file)
		return -1;
	return bpf_probe_read_kernel_str(dst, size, BPF_CORE_READ(file, f_path.dentry, d_name.name));
}

/* Copies the arguments that the watch flags ask for. */
static __always_inline void copy_strs(struct arg_strs *s, struct pt_regs *regs, __u32 flags, bool compat)
{
	__u32 n = 0;

	s->read = 0;
	for (int i = 0; i < 6 && n < SYSCALL_STRS; i++) {
		char *dst = s->str[n & (SYSCALL_STRS - 1)];
		long len = -1;

		if (i == 0 && (flags & WATCH_FD0))
			len = fd_name(dst, SYSCALL_STR_LEN, (__u32)sys_arg(regs, 0, compat));
		else if (flags & (WATCH_STR << i))
			len = bpf_probe_read_user_str(dst, SYSCALL_STR_LEN, (void *)sys_arg(regs, i, compat));
		if (len > 0) {
			s->read |= 1 << i;
			n++;
		}
	}
}

static __always_inline __u8 path_mode_of(struct path_key *key)
{
	__u8 *mode;

	key->prefixlen = PATH_LEN * 8;
	mode = bpf_map_lookup_elem(&sensitive_paths, key);
	return mode ? *mode : 0;
}

#define PATH_FILE (PATH_ANY | PATH_WRITE)

/* Reads path argument i into scratch slot and returns its prefix mode, or 0
 * if it is not under a sensitive prefix. Sets *unread if it was not in memory. */
static __always_inline __u8 match_path(struct pt_regs *regs, bool compat, __u8 i, __u32 slot,
				       struct path_key **out, bool *unread)
{
	struct path_key *key;

	*out = 0;
	if (i == ARG_NONE)
		return 0;
	key = bpf_map_lookup_elem(&path_scratch, &slot);
	if (!key)
		return 0;
	key->path[0] = 0;
	*out = key;
	if (bpf_probe_read_user_str(key->path, sizeof(key->path), (const char *)sys_arg(regs, i, compat)) <= 0) {
		key->path[0] = 0;
		*unread = true;
		return 0;
	}
	return path_mode_of(key) & PATH_FILE;
}

/* Reports path-taking syscalls (opens, unlink, rename, chmod, ...) on
 * sensitive prefixes, by the path the caller gave. This is what sees failed
 * attempts; file_event_resolved() cannot be fooled about the path. Returns
 * RETRY_PATH if a path could not be read yet. */
static __noinline __u32 check_file_op(struct pt_regs *regs, __u32 nr, bool compat, bool returned)
{
	struct path_key *k1, *k2;
	struct file_event *e;
	struct file_op *op;
	__u8 mode;
	int flags = 0;
	bool write, unread = false;

	op = bpf_map_lookup_elem(&file_ops, &nr);
	if (!op || !op->kind)
		return 0;
	mode = match_path(regs, compat, op->path_arg, 0, &k1, &unread);
	mode |= match_path(regs, compat, op->path2_arg, 1, &k2, &unread);
	if (!mode)
		return unread ? RETRY_PATH : 0;

	/* Only matched paths get here, so the flags are read rarely. */
	if (op->kind == FOP_OPEN_HOW) {
		/* struct open_how *; flags is its first member. */
		__u64 f = 0;
		bpf_probe_read_user(&f, sizeof(f), (void *)sys_arg(regs, op->flags_arg, compat));
		flags = (int)f;
	} else if (op->flags_arg != ARG_NONE) {
		flags = (int)sys_arg(regs, op->flags_arg, compat);
	}
	write = op->kind == FOP_MODIFY || (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC));
	/* PATH_WRITE prefixes only matter for modifications. */
	if (!(mode & PATH_ANY) && !write)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}

	fill_hdr(&e->hdr, EVENT_FILE);
	e->nr     = nr;
	e->flags  = flags;
	e->mode   = op->mode_arg != ARG_NONE ? (__u32)sys_arg(regs, op->mode_arg, compat) : 0;
	e->modify = op->kind == FOP_MODIFY;
	e->hook   = FILE_CALL;
	e->awaits = 1;
	for (int i = 0; i < 6; i++)
		e->args[i] = sys_arg(regs, i, compat);
	e->path[0] = 0;
	e->path2[0] = 0;
	if (k1)
		__builtin_memcpy(e->path, k1->path, sizeof(e->path));
	if (k2)
		__builtin_memcpy(e->path2, k2->path, sizeof(e->path2));
	bpf_ringbuf_submit(e, 0);
	if (!returned)
		await_return(nr, 0);
	return 0;
}

/* True if a target pid argument names the monitor, or every process. */
static __always_inline bool targets_self(__u64 arg)
{
	__s32 pid = (__s32)arg;

	return pid == -1 || (self_tgid && pid == (__s32)self_tgid);
}

SEC("tp_btf/sys_enter")
int BPF_PROG(handle_sys_enter, struct pt_regs *regs, long id)
{
	struct syscall_event *e;
	__u32 nr = (__u32)id;
	__u32 tgid, *watch, missing, retry;
	bool compat = in_compat_call();
	__u64 *cnt, one = 1;

	if (nr >= MAX_SYSCALLS || (compat && !native_nr(&nr)))
		return 0;
	tgid = current_pid_tgid() >> 32;
	if (!tgid || tgid == self_tgid)
		return 0;

	cnt = bpf_map_lookup_elem(&syscall_counts, &nr);
	if (cnt)
		(*cnt)++;

	cnt = bpf_map_lookup_elem(&proc_syscalls, &tgid);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
	else
		bpf_map_update_elem(&proc_syscalls, &tgid, &one, BPF_NOEXIST);

	retry = check_file_op(regs, nr, compat, false);
	if (retry)
		await_return(nr, retry);

	watch = bpf_map_lookup_elem(&syscall_watch, &nr);
	if (!watch || !*watch)
		return 0;
	if (!(*watch & WATCH_EMIT) &&
	    !((*watch & WATCH_SELF0) && targets_self(sys_arg(regs, 0, compat))) &&
	    !((*watch & WATCH_SELF1) && targets_self(sys_arg(regs, 1, compat))))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}

	fill_hdr(&e->hdr, EVENT_SYSCALL);
	e->nr      = nr;
	for (int i = 0; i < 6; i++)
		e->args[i] = sys_arg(regs, i, compat);
	copy_strs(&e->strs, regs, *watch, compat);
	missing = ((*watch / WATCH_STR) & ~e->strs.read) | retry;

	bpf_ringbuf_submit(e, 0);
	await_return(nr, missing);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(handle_sys_exit, struct pt_regs *regs, long ret)
{
	__u32 nr = (__u32)BPF_CORE_READ(regs, orig_ax);
	struct sysret_event *e;
	struct file_op *op;
	bool compat = in_compat_call();
	__u32 *watch;
	struct reported_call reported, *called;
	__u64 id;

	if (compat && !native_nr(&nr))
		return 0;
	/* Array lookups are cheap; most calls stop here. */
	watch = bpf_map_lookup_elem(&syscall_watch, &nr);
	op = bpf_map_lookup_elem(&file_ops, &nr);
	if (!(watch && *watch) && !(op && op->kind))
		return 0;

	id = bpf_get_current_pid_tgid();
	called = bpf_map_lookup_elem(&reported_calls, &id);
	if (!called)
		return 0;
	reported = *called;
	bpf_map_delete_elem(&reported_calls, &id);
	if (reported.nr != nr)
		return 0;
	if (reported.missing & RETRY_PATH)
		check_file_op(regs, nr, compat, true);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EVENT_SYSRET);
	e->nr  = nr;
	e->ret = ret;
	/* The kernel has loaded them by now. */
	copy_strs(&e->strs, regs, (reported.missing & ~RETRY_PATH) * WATCH_STR, compat);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* -------------------------------------------------------------- LSM hooks */

/*
 * Defines both forms of a hook: lsm_NAME for the BPF LSM, and trace_NAME for
 * kernels where that is not enabled, on the function that calls the LSMs.
 * Userspace attaches one of them. As LSM programs they only observe: 0 leaves
 * the decision to others.
 */
#define OBSERVE(name, hook, func, call, args...)                                       \
	SEC("lsm/" hook) int BPF_PROG(lsm_##name, args) { call; return 0; }            \
	SEC("fentry/" func) int BPF_PROG(trace_##name, args) { call; return 0; }

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} lsm_seen SEC(".maps");

/* Attached for a moment at startup. A kernel accepts LSM programs even if it
 * was booted without the BPF LSM, and then never runs them. */
SEC("lsm/file_open")
int BPF_PROG(lsm_check, struct file *file)
{
	__u32 k = 0, yes = 1;

	if ((__u32)(current_pid_tgid() >> 32) == self_tgid)
		bpf_map_update_elem(&lsm_seen, &k, &yes, BPF_ANY);
	return 0;
}

/* ----------------------------------------------------------- resolved files */

#define PF_IO_WORKER 0x00000010
#define PF_KTHREAD   0x00200000
#define NR_IO_URING_ENTER 426
#define O_LARGEFILE_ 0100000

#define S_IFMT_  0170000
#define S_IFREG_ 0100000

#define MAX_DEPTH 32 /* path components */

/* Scratch for one resolved path. pad takes what the last component writes past
 * the key. */
struct walk {
	__u64 names[MAX_DEPTH]; /* pointers, last component first */
	__u32 n, bind, off; /* counters */
	__u64 dentry, vfs; /* arguments of walk_up(), which cannot take pointers */
	struct path_key key;
	char pad[PATH_LEN];
};

/* Two per hook: a hook can be preempted by another one on the same cpu. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 32);
	__type(key, __u32);
	__type(value, struct walk);
} walks SEC(".maps");

#define WALK_FAILED 0
#define WALK_OK     1
#define WALK_BIND   2 /* reached through a mount of a part of a file system */

/* Collects the names above w->dentry into w->names and counts them in w->n.
 * Returns WALK_*. Not static, so that the verifier checks it once and not in
 * every caller. The counters are in the map because the verifier does not
 * follow values there, and would go through every combination otherwise. */
__noinline int walk_up(struct walk *w)
{
	struct dentry *d, *root = 0;
	struct mount *m = 0;

	if (!w)
		return WALK_FAILED;
	w->n = 0;
	w->bind = WALK_OK;
	d = (struct dentry *)w->dentry;
	if (w->vfs) {
		m = (void *)w->vfs - bpf_core_field_offset(struct mount, mnt);
		root = BPF_CORE_READ(m, mnt.mnt_root);
	}
	for (int i = 0; i < MAX_DEPTH + 16; i++) {
		struct dentry *parent = BPF_CORE_READ(d, d_parent);
		__u32 n;

		if (d == root || d == parent) {
			struct mount *up;

			if (!m)
				return w->bind;
			if (d != parent)
				w->bind = WALK_BIND;
			up = BPF_CORE_READ(m, mnt_parent);
			if (up == m || !up)
				return w->bind;
			d = BPF_CORE_READ(m, mnt_mountpoint);
			m = up;
			root = BPF_CORE_READ(m, mnt.mnt_root);
			continue;
		}
		n = w->n;
		if (n >= MAX_DEPTH)
			break; /* sensitive prefixes are not that deep */
		barrier_var(n);
		n &= MAX_DEPTH - 1;
		w->names[n] = (__u64)BPF_CORE_READ(d, d_name.name);
		w->n = n + 1;
		d = parent;
	}
	return WALK_FAILED;
}

/* Joins w->names to w->key and returns its prefix mode. */
__noinline int write_path(struct walk *w)
{
	if (!w)
		return 0;
	w->off = 0;
	w->key.path[0] = '/';
	w->key.path[1] = 0;
	for (int i = 0; i < MAX_DEPTH; i++) {
		__u32 n = w->n - 1, off = w->off;
		long len;

		if (n >= MAX_DEPTH || off >= PATH_LEN - 1)
			break;
		w->n = n;
		/* Repeats the checks above in a form that the verifier follows. */
		barrier_var(n);
		barrier_var(off);
		n &= MAX_DEPTH - 1;
		off &= PATH_LEN - 1;
		w->key.path[off] = '/';
		len = bpf_probe_read_kernel_str(&w->key.path[off + 1], PATH_LEN, (void *)w->names[n]);
		if (len <= 0)
			return 0;
		w->off = off + len;
	}
	w->key.path[PATH_LEN - 1] = 0;
	return path_mode_of(&w->key);
}

/*
 * Writes the path of a dentry to w->key and returns its prefix mode. The path
 * goes up to the root of the mount namespace, whatever the root directory of
 * the process is. Without vfs it stops at the root of the file system instead, which is the original place of a bind mounted file. Sets
 * *bind if the file was reached through a mount of a part of a file system.
 */
static __always_inline __u32 walk_path(struct walk *w, struct dentry *d, struct vfsmount *vfs, __u32 *bind)
{
	int res;

	w->dentry = (__u64)d;
	w->vfs = (__u64)vfs;
	res = walk_up(w);
	if (res == WALK_FAILED) {
		w->key.path[0] = 0;
		return 0;
	}
	*bind = res == WALK_BIND;
	return write_path(w);
}

/* Resolves a file into slot. Returns its prefix mode, among wanted. */
static __always_inline __u32 resolve_as(__u32 wanted, __u32 slot, struct dentry *d, struct vfsmount *vfs,
					struct walk **out)
{
	struct walk *w = bpf_map_lookup_elem(&walks, &slot);
	__u32 mode, bind = 0, unused;

	*out = w;
	if (!w)
		return 0;
	mode = walk_path(w, d, vfs, &bind) & wanted;
	if (mode || !bind)
		return mode;
	/* A bind mount, or a detached one, gives files another path. */
	mode = walk_path(w, d, 0, &unused) & wanted;
	if (!mode)
		walk_path(w, d, vfs, &unused); /* for the report, if the other path matches */
	return mode;
}

static __always_inline __u32 resolve(__u32 slot, struct dentry *d, struct vfsmount *vfs, struct walk **out)
{
	return resolve_as(PATH_FILE, slot, d, vfs, out);
}

/* The syscall that current is in. */
static __always_inline struct pt_regs *current_call(__u32 *nr, bool *compat)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct pt_regs *regs = (struct pt_regs *)bpf_task_pt_regs(t);

	*compat = false;
	if (t->flags & PF_IO_WORKER) {
		*nr = NR_IO_URING_ENTER;
		return 0;
	}
	*compat = in_compat_call();
	*nr = (__u32)BPF_CORE_READ(regs, orig_ax);
	if (*compat && !native_nr(nr))
		*nr = MAX_SYSCALLS; /* unknown */
	return regs;
}

static __always_inline bool skip_file_hook(void)
{
	struct task_struct *t = bpf_get_current_task_btf();

	return ((t->flags & PF_KTHREAD) && !(t->flags & PF_IO_WORKER)) || skip_current();
}

static __always_inline int file_event_resolved(__u32 hook, struct walk *w1, struct walk *w2, int flags, __u32 mode)
{
	struct reported_call call = {};
	struct file_event *e;
	struct pt_regs *regs;
	struct file_op *op;
	bool compat;
	__u32 nr;
	__u64 id;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	regs = current_call(&nr, &compat);
	fill_hdr(&e->hdr, EVENT_FILE);
	e->nr     = nr;
	e->flags  = flags;
	e->mode   = mode;
	e->modify = hook != FILE_OPEN;
	e->hook   = hook;
	for (int i = 0; i < 6; i++)
		e->args[i] = regs ? sys_arg(regs, i, compat) : 0;
	e->path[0] = 0;
	e->path2[0] = 0;
	if (w1)
		__builtin_memcpy(e->path, w1->key.path, sizeof(e->path));
	if (w2)
		__builtin_memcpy(e->path2, w2->key.path, sizeof(e->path2));

	/* sys_exit reports the return of the path-taking syscalls. */
	op = bpf_map_lookup_elem(&file_ops, &nr);
	e->awaits = op && op->kind;
	bpf_ringbuf_submit(e, 0);
	if (op && op->kind) {
		id = bpf_get_current_pid_tgid();
		call.nr = nr;
		/* Keep what sys_enter noted. */
		bpf_map_update_elem(&reported_calls, &id, &call, BPF_NOEXIST);
	}
	return 0;
}

static __always_inline int modified(__u32 hook, struct dentry *d, struct vfsmount *vfs, __u32 mode)
{
	struct walk *w;

	if (skip_file_hook() || !resolve(hook * 2, d, vfs, &w))
		return 0;
	return file_event_resolved(hook, w, 0, 0, mode);
}

#define MNT_NS_INTERNAL ((void *)-22L) /* ERR_PTR(-EINVAL) */

/* overlayfs opens the file below its own as well: under the same path in some
 * kernels, on a mount that only the kernel can use in others. */
static __always_inline bool is_layer(struct file *file)
{
	struct mount *m = (void *)file->f_path.mnt - bpf_core_field_offset(struct mount, mnt);

	return file->f_inode != file->f_path.dentry->d_inode ||
	       (void *)BPF_CORE_READ(m, mnt_ns) == MNT_NS_INTERNAL;
}

static __always_inline struct security_event *new_security_event(__u32 op)
{
	struct security_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	bool compat;

	if (!e) {
		bump_drop();
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	fill_hdr(&e->hdr, EVENT_SECURITY);
	e->op = op;
	current_call(&e->nr, &compat);
	return e;
}

#define S_IFCHR_ 0020000
#define S_IFBLK_ 0060000
#define MEM_MAJOR 1

/* A disk, or /dev/mem, /dev/kmem or /dev/port, whatever the node is called. */
static __always_inline void device_opened(struct inode *inode, struct walk *w, int flags)
{
	umode_t type = inode->i_mode & S_IFMT_;
	struct security_event *e;
	__u32 major, minor;

	if (type != S_IFBLK_ && type != S_IFCHR_)
		return;
	major = inode->i_rdev >> 20;
	minor = inode->i_rdev & 0xfffff;
	if (type == S_IFCHR_ && !(major == MEM_MAJOR && (minor == 1 || minor == 2 || minor == 4)))
		return;
	e = new_security_event(SEC_DEVICE_OPEN);
	if (!e)
		return;
	e->flags = flags;
	e->a = major;
	e->b = minor;
	e->c = type == S_IFBLK_;
	__builtin_memcpy(e->object, w->key.path, sizeof(e->object));
	bpf_ringbuf_submit(e, 0);
}

/* Every open that passed the permission checks, by any syscall or io_uring. */
static __always_inline int on_open(struct file *file)
{
	int flags = file->f_flags & ~O_LARGEFILE_;
	struct walk *w;
	__u32 mode;

	if (is_layer(file) || skip_file_hook())
		return 0;
	mode = resolve(FILE_OPEN * 2, file->f_path.dentry, file->f_path.mnt, &w);
	if (w)
		device_opened(file->f_inode, w, flags);
	if (!mode || (!(mode & PATH_ANY) && !(flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC))))
		return 0;
	return file_event_resolved(FILE_OPEN, w, 0, flags, 0);
}

OBSERVE(open, "file_open", "security_file_open", on_open(file),
	struct file *file)

static __always_inline int on_unlink(const struct path *dir, struct dentry *dentry)
{
	return modified(FILE_UNLINK, dentry, dir->mnt, 0);
}

OBSERVE(unlink, "path_unlink", "security_path_unlink", on_unlink(dir, dentry),
	const struct path *dir, struct dentry *dentry)

static __always_inline int on_chmod(const struct path *path, umode_t mode)
{
	return modified(FILE_CHMOD, path->dentry, path->mnt, mode);
}

OBSERVE(chmod, "path_chmod", "security_path_chmod", on_chmod(path, mode),
	const struct path *path, umode_t mode)

static __always_inline int on_chown(const struct path *path)
{
	return modified(FILE_CHOWN, path->dentry, path->mnt, 0);
}

OBSERVE(chown, "path_chown", "security_path_chown", on_chown(path),
	const struct path *path)

/* Also runs for O_TRUNC, which the open has reported. */
static __always_inline int on_truncate(const struct path *path)
{
	struct file_op *op;
	bool compat;
	__u32 nr;

	current_call(&nr, &compat);
	op = bpf_map_lookup_elem(&file_ops, &nr);
	if (!op || op->kind != FOP_MODIFY)
		return 0;
	return modified(FILE_TRUNCATE, path->dentry, path->mnt, 0);
}

OBSERVE(truncate, "path_truncate", "security_path_truncate", on_truncate(path),
	const struct path *path)

/* There is no LSM hook that has the mount. */
SEC("fentry/vfs_utimes")
int BPF_PROG(trace_utimes, const struct path *path)
{
	return modified(FILE_UTIMES, path->dentry, path->mnt, 0);
}

/* The kernel does not say through which mount an attribute is set. Take that
 * of the working or root directory if it is of the same file system. */
static __always_inline int xattr_set(struct dentry *d)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct super_block *sb = BPF_CORE_READ(d, d_sb);
	struct vfsmount *vfs = BPF_CORE_READ(t, fs, pwd.mnt);

	if (vfs && BPF_CORE_READ(vfs, mnt_sb) != sb)
		vfs = BPF_CORE_READ(t, fs, root.mnt);
	if (vfs && BPF_CORE_READ(vfs, mnt_sb) != sb)
		vfs = 0;
	return modified(FILE_XATTR, d, vfs, 0);
}

static __always_inline int on_setxattr(struct dentry *dentry)
{
	return xattr_set(dentry);
}

OBSERVE(setxattr, "inode_setxattr", "security_inode_setxattr", on_setxattr(dentry),
	struct mnt_idmap *idmap, struct dentry *dentry)

static __always_inline int on_set_acl(struct dentry *dentry)
{
	return xattr_set(dentry);
}

OBSERVE(set_acl, "inode_set_acl", "security_inode_set_acl", on_set_acl(dentry),
	struct mnt_idmap *idmap, struct dentry *dentry)

/* Also runs for a file that an open creates, which the open reports. */
static __always_inline int on_mknod(const struct path *dir, struct dentry *dentry, umode_t mode)
{
	struct file_op *op;
	bool compat;
	__u32 nr;

	current_call(&nr, &compat);
	op = bpf_map_lookup_elem(&file_ops, &nr);
	if ((mode & S_IFMT_) == S_IFREG_ && (!op || op->kind != FOP_MODIFY))
		return 0;
	return modified(FILE_MKNOD, dentry, dir->mnt, mode);
}

OBSERVE(mknod, "path_mknod", "security_path_mknod", on_mknod(dir, dentry, mode),
	const struct path *dir, struct dentry *dentry, umode_t mode)

/* path2 is the target, as in a FILE_CALL. */
static __always_inline int on_symlink(const struct path *dir, struct dentry *dentry, const char *target)
{
	__u32 slot = FILE_SYMLINK * 2 + 1;
	struct walk *w, *w2;
	__u32 mode;

	if (skip_file_hook())
		return 0;
	mode = resolve(FILE_SYMLINK * 2, dentry, dir->mnt, &w);
	w2 = bpf_map_lookup_elem(&walks, &slot);
	if (!w2)
		return 0;
	w2->key.path[0] = 0;
	bpf_probe_read_kernel_str(w2->key.path, sizeof(w2->key.path), target);
	if (!mode && !(path_mode_of(&w2->key) & PATH_FILE))
		return 0;
	return file_event_resolved(FILE_SYMLINK, w, w2, 0, 0);
}

OBSERVE(symlink, "path_symlink", "security_path_symlink", on_symlink(dir, dentry, target),
	const struct path *dir, struct dentry *dentry, const char *target)

static __always_inline int moved(__u32 hook, struct dentry *from, struct dentry *to, struct vfsmount *vfs)
{
	struct walk *w, *w2;
	__u32 mode;

	if (skip_file_hook())
		return 0;
	/* Both are on one mount: the kernel refuses anything else. */
	mode = resolve(hook * 2, from, vfs, &w);
	mode |= resolve(hook * 2 + 1, to, vfs, &w2);
	return mode ? file_event_resolved(hook, w, w2, 0, 0) : 0;
}

static __always_inline int on_rename(struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{
	return moved(FILE_RENAME, old_dentry, new_dentry, new_dir->mnt);
}

OBSERVE(rename, "path_rename", "security_path_rename", on_rename(old_dentry, new_dir, new_dentry),
	const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)

static __always_inline int on_link(struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{
	return moved(FILE_LINK, old_dentry, new_dentry, new_dir->mnt);
}

OBSERVE(link, "path_link", "security_path_link", on_link(old_dentry, new_dir, new_dentry),
	struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)

/* -------------------------------------------------------- security events */

#define PTRACE_MODE_ATTACH_ 0x02
#define SOCK_RAW_    3
#define SOCK_PACKET_ 10
#define AF_PACKET_   17
#define SLOT_SOCKET  24
#define SLOT_MODULE  25
#define NR_BPF       321

/* ptrace, process_vm_*, /proc/PID/mem, pidfd_getfd, ... Reading less, as ps
 * does, has no PTRACE_MODE_ATTACH. */
static __always_inline int on_process_access(struct task_struct *child, unsigned int mode)
{
	struct security_event *e;

	if (!(mode & PTRACE_MODE_ATTACH_) || skip_file_hook())
		return 0;
	e = new_security_event(SEC_PROCESS_ACCESS);
	if (!e)
		return 0;
	e->target = task_tgid_ns(child);
	BPF_CORE_READ_STR_INTO(&e->target_comm, child, group_leader, comm);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

OBSERVE(process_access, "ptrace_access_check", "security_ptrace_access_check", on_process_access(child, mode),
	struct task_struct *child, unsigned int mode)

static __always_inline int on_raw_socket(int family, int type, int protocol, int kern)
{
	struct security_event *e;

	if (kern || (family != AF_PACKET_ && type != SOCK_PACKET_ &&
		     !(type == SOCK_RAW_ && (family == AF_INET || family == AF_INET6))))
		return 0;
	if (skip_file_hook())
		return 0;
	e = new_security_event(SEC_RAW_SOCKET);
	if (!e)
		return 0;
	e->a = family;
	e->b = type;
	e->c = family == AF_PACKET_ ? bpf_ntohs((__u16)protocol) : protocol;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

OBSERVE(raw_socket, "socket_create", "security_socket_create", on_raw_socket(family, type, protocol, kern),
	int family, int type, int protocol, int kern)

static __always_inline int on_unix_connect(struct sock *other)
{
	struct unix_sock *u = (struct unix_sock *)other;
	struct dentry *d = BPF_CORE_READ(u, path.dentry);
	struct security_event *e;
	struct walk *w;

	if (!d || skip_file_hook()) /* no path: an abstract socket */
		return 0;
	if (!resolve_as(PATH_SOCKET, SLOT_SOCKET, d, BPF_CORE_READ(u, path.mnt), &w))
		return 0;
	e = new_security_event(SEC_SOCKET_ACCESS);
	if (!e)
		return 0;
	__builtin_memcpy(e->object, w->key.path, sizeof(e->object));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

OBSERVE(unix_connect, "unix_stream_connect", "security_unix_stream_connect", on_unix_connect(other),
	struct sock *sock, struct sock *other)

/* Also sees clone() and clone3(), unlike a watch on unshare(). */
static __always_inline int on_userns(void)
{
	struct security_event *e;

	if (skip_file_hook())
		return 0;
	e = new_security_event(SEC_USERNS_CREATE);
	if (e)
		bpf_ringbuf_submit(e, 0);
	return 0;
}

OBSERVE(userns, "userns_create", "security_create_user_ns", on_userns(), const struct cred *cred)

/* Completes a reported bpf() call with what its attributes say. */
static __always_inline int on_bpf(int cmd, union bpf_attr *attr)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct reported_call *call = bpf_map_lookup_elem(&reported_calls, &id);
	struct bpf_event *e;

	if (!call || call->nr != NR_BPF)
		return 0;
	if (cmd != BPF_PROG_LOAD && cmd != BPF_MAP_CREATE && cmd != BPF_OBJ_PIN && cmd != BPF_OBJ_GET)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EVENT_BPF);
	e->cmd = cmd;
	e->type = 0;
	e->name[0] = 0;
	if (cmd == BPF_PROG_LOAD) {
		e->type = BPF_CORE_READ(attr, prog_type);
		bpf_core_read_str(e->name, sizeof(e->name), &attr->prog_name);
	} else if (cmd == BPF_MAP_CREATE) {
		e->type = BPF_CORE_READ(attr, map_type);
		bpf_core_read_str(e->name, sizeof(e->name), &attr->map_name);
	} else {
		bpf_probe_read_user_str(e->name, sizeof(e->name), (void *)BPF_CORE_READ(attr, pathname));
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

OBSERVE(bpf, "bpf", "security_bpf", on_bpf(cmd, attr), int cmd, union bpf_attr *attr)

/* The file of finit_module, while the caller cannot change it any more. */
static __always_inline int on_read_file(struct file *file, enum kernel_read_file_id id)
{
	struct module_event *e;
	struct walk *w;

	if (id != READING_MODULE && id != READING_MODULE_COMPRESSED)
		return 0;
	if (!file || skip_file_hook())
		return 0;
	resolve(SLOT_MODULE, BPF_CORE_READ(file, f_path.dentry), BPF_CORE_READ(file, f_path.mnt), &w);
	if (!w)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EVENT_MODULE);
	e->name[0] = 0;
	__builtin_memcpy(e->path, w->key.path, sizeof(e->path));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

OBSERVE(read_file, "kernel_read_file", "security_kernel_read_file", on_read_file(file, id),
	struct file *file, enum kernel_read_file_id id)

/* Runs inside init_module/finit_module once the kernel has accepted the
 * module, and before any code of the module does. */
SEC("raw_tp/module_load")
int handle_module_load(struct bpf_raw_tracepoint_args *ctx)
{
	struct module *mod = (struct module *)ctx->args[0];
	struct module_event *e;

	if (skip_current() || !bpf_core_field_exists(mod->name))
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EVENT_MODULE);
	e->name[0] = 0;
	e->path[0] = 0;
	bpf_core_read_str(e->name, sizeof(e->name), &mod->name);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ---------------------------------------------------------------- network */

SEC("kprobe/tcp_connect")
int BPF_KPROBE(handle_tcp_connect, struct sock *sk)
{
	return emit_sock(sk, NET_CONNECT, IPPROTO_TCP);
}

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(handle_accept, struct sock *sk)
{
	return emit_sock(sk, NET_ACCEPT, IPPROTO_TCP);
}

SEC("lsm/socket_listen")
int BPF_PROG(lsm_listen, struct socket *sock)
{
	struct sock *sk = sock->sk;
	__u16 proto = sk ? BPF_CORE_READ(sk, sk_protocol) : 0;

	if (proto == IPPROTO_TCP || proto == IPPROTO_MPTCP)
		emit_sock(sk, NET_LISTEN, IPPROTO_TCP);
	return 0;
}

/* Without the BPF LSM. */
SEC("kprobe/inet_listen")
int BPF_KPROBE(handle_listen, struct socket *sock, int backlog)
{
	return emit_sock(BPF_CORE_READ(sock, sk), NET_LISTEN, IPPROTO_TCP);
}

/* -------------------------------------------------------------------- dns */

#define DNS_PORT 53

/* Before Linux 6.4. */
struct iov_iter___old {
	const struct iovec *iov;
};

/*
 * Copy what a message carries: the bytes still to send, or if done is not 0,
 * the last done bytes that were received into it. Returns the length.
 */
static __always_inline __u32 copy_msg(__u8 *data, struct msghdr *msg, __u64 done)
{
	struct iov_iter *it = &msg->msg_iter;
	__u8 type = BPF_CORE_READ(it, iter_type);
	__u64 off = BPF_CORE_READ(it, iov_offset);
	const struct iovec *iov;
	struct iovec v[2] = {};
	__u32 n, m;

	if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
	    type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
		v[0].iov_base = BPF_CORE_READ(it, ubuf);
		v[0].iov_len  = off + BPF_CORE_READ(it, count);
	} else if (type == bpf_core_enum_value(enum iter_type, ITER_IOVEC)) {
		if (bpf_core_field_exists(it->__iov))
			iov = BPF_CORE_READ(it, __iov);
		else
			iov = BPF_CORE_READ((struct iov_iter___old *)it, iov);
		if (BPF_CORE_READ(it, nr_segs) > 1)
			bpf_probe_read_kernel(v, sizeof(v), iov);
		else
			bpf_probe_read_kernel(v, sizeof(v[0]), iov);
	} else {
		return 0; /* sent by the kernel itself */
	}

	if (done) {
		if (done > off)
			return 0;
		n = done > DNS_DATA_LEN ? DNS_DATA_LEN : done;
		off -= done;
	} else {
		if (v[0].iov_len < off)
			return 0;
		v[0].iov_len -= off;
		n = v[0].iov_len > DNS_DATA_LEN ? DNS_DATA_LEN : v[0].iov_len;
	}
	barrier_var(n);
	if (n > DNS_DATA_LEN || bpf_probe_read_user(data, n, v[0].iov_base + off))
		return 0;
	if (done || !v[1].iov_len)
		return n;

	/* Over TCP the length often comes from a buffer of its own. */
	barrier_var(n);
	if (n >= DNS_DATA_LEN)
		return n;
	m = v[1].iov_len >= DNS_DATA_LEN / 2 ? DNS_DATA_LEN / 2 - 1 : v[1].iov_len;
	barrier_var(m);
	m &= DNS_DATA_LEN / 2 - 1; /* tells the verifier what is known already */
	if (n > DNS_DATA_LEN / 2)
		return n;
	if (bpf_probe_read_user(data + n, m, v[1].iov_base))
		return n;
	return n + m;
}

static __always_inline void emit_dns(struct msghdr *msg, __u8 kind, __u8 proto, __u16 family,
				     const __u8 *server, __u64 done)
{
	struct dns_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e) {
		bump_drop();
		return;
	}
	fill_hdr(&e->hdr, EVENT_DNS);
	e->kind     = kind;
	e->protocol = proto;
	e->family   = family;
	e->status   = 0;
	__builtin_memcpy(e->server, server, 16);
	e->len = copy_msg(e->data, msg, done);
	if (e->len < 12) /* not even a DNS header */
		bpf_ringbuf_discard(e, 0);
	else
		bpf_ringbuf_submit(e, 0);
}

/* Finds the server if this is DNS; its family, or 0. */
static __always_inline __u16 dns_server(struct sock *sk, struct msghdr *msg, __u16 proto, __u8 *addr)
{
	__u16 port = BPF_CORE_READ(sk, __sk_common.skc_dport);
	struct sockaddr_in6 sa = {};
	struct net_event e = {};
	void *name;

	/* Unconnected sockets have the other side in msg_name, with the port in
	 * the same place for both families. */
	if (proto == IPPROTO_UDP && (name = BPF_CORE_READ(msg, msg_name))) {
		bpf_probe_read_kernel(&sa, sizeof(sa), name);
		port = sa.sin6_port;
	}
	if (port != bpf_htons(DNS_PORT) || skip_current())
		return 0;
	if (sa.sin6_family == AF_INET) {
		__builtin_memcpy(addr, &((struct sockaddr_in *)&sa)->sin_addr, 4);
		return AF_INET;
	}
	if (sa.sin6_family == AF_INET6) {
		__builtin_memcpy(addr, &sa.sin6_addr, 16);
		return AF_INET6;
	}
	if (fill_sock(&e, sk) < 0)
		return 0;
	__builtin_memcpy(addr, e.daddr, 16);
	return e.family;
}

static __always_inline int dns_sent(struct sock *sk, struct msghdr *msg, __u16 proto)
{
	__u8 addr[16] = {};
	__u16 family = dns_server(sk, msg, proto, addr);

	if (family)
		emit_dns(msg, DNS_SENT, proto, family, addr, 0);
	return 0;
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(dns_tcp_send, struct sock *sk, struct msghdr *msg)
{
	return dns_sent(sk, msg, IPPROTO_TCP);
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(dns_udp_send, struct sock *sk, struct msghdr *msg)
{
	return dns_sent(sk, msg, IPPROTO_UDP);
}

/* For ::ffff:a.b.c.d this calls udp_sendmsg; the question is then seen twice,
 * which the reader takes for a repetition. */
SEC("fentry/udpv6_sendmsg")
int BPF_PROG(dns_udpv6_send, struct sock *sk, struct msghdr *msg)
{
	return dns_sent(sk, msg, IPPROTO_UDP);
}

/* The buffer of the caller has the whole message, whereas that of the packet
 * may be spread over pages. The number of arguments differs between kernels,
 * hence bpf_get_func_ret. */
static __always_inline int dns_received(void *ctx, struct sock *sk, struct msghdr *msg, __u16 proto)
{
	__u8 addr[16] = {};
	__u16 family = dns_server(sk, msg, proto, addr);
	__u64 ret = 0;

	if (family && !bpf_get_func_ret(ctx, &ret) && (int)ret > 0)
		emit_dns(msg, DNS_RECEIVED, proto, family, addr, (__u32)ret);
	return 0;
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(dns_udp_recv, struct sock *sk, struct msghdr *msg)
{
	return dns_received(ctx, sk, msg, IPPROTO_UDP);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(dns_udpv6_recv, struct sock *sk, struct msghdr *msg)
{
	return dns_received(ctx, sk, msg, IPPROTO_UDP);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(dns_tcp_recv, struct sock *sk, struct msghdr *msg)
{
	return dns_received(ctx, sk, msg, IPPROTO_TCP);
}

/* Where running getaddrinfo() calls will store their result, by thread. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u64);
} lookups SEC(".maps");

SEC("uprobe")
int BPF_KPROBE(getaddrinfo_enter, const char *node, const char *service, const void *hints, void *res)
{
	__u64 id = bpf_get_current_pid_tgid(), out = (__u64)res;
	struct dns_event *e;
	long n;

	if (!node || skip_current())
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EVENT_DNS);
	e->kind = DNS_LOOKUP;
	e->protocol = 0;
	e->family = 0;
	e->status = 0;
	__builtin_memset(e->server, 0, sizeof(e->server));
	n = bpf_probe_read_user_str(e->data, PATH_LEN, node);
	if (n <= 1) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	e->len = n - 1;
	bpf_ringbuf_submit(e, 0);
	bpf_map_update_elem(&lookups, &id, &out, BPF_ANY);
	return 0;
}

/* struct addrinfo of the x86_64 C libraries. */
struct user_addrinfo {
	__s32 flags, family, socktype, protocol;
	__u32 addrlen, _pad;
	void *a, *b; /* address and canonical name; musl and glibc agree */
	struct user_addrinfo *next;
};

SEC("uretprobe")
int BPF_KRETPROBE(getaddrinfo_exit, int ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 *out = bpf_map_lookup_elem(&lookups, &id);
	struct user_addrinfo *next = 0;
	struct dns_addr *addrs;
	struct dns_event *e;
	__u32 n = 0;

	if (!out)
		return 0;
	if (!ret)
		bpf_probe_read_user(&next, sizeof(next), (void *)*out);
	bpf_map_delete_elem(&lookups, &id);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EVENT_DNS);
	e->kind = DNS_RESOLVED;
	e->protocol = 0;
	e->family = 0;
	e->status = ret;
	__builtin_memset(e->server, 0, sizeof(e->server));
	addrs = (struct dns_addr *)e->data;
	for (int i = 0; i < DNS_ADDRS && next; i++) {
		struct user_addrinfo ai = {};
		struct sockaddr_in6 sa = {};

		if (bpf_probe_read_user(&ai, sizeof(ai), next))
			break;
		next = ai.next;
		__builtin_memset(&addrs[i], 0, sizeof(addrs[i]));
		n = i + 1;
		if (ai.family == AF_INET) {
			bpf_probe_read_user(&sa, sizeof(struct sockaddr_in), ai.a);
			__builtin_memcpy(addrs[i].addr, &((struct sockaddr_in *)&sa)->sin_addr, 4);
		} else if (ai.family == AF_INET6) {
			bpf_probe_read_user(&sa, sizeof(sa), ai.a);
			__builtin_memcpy(addrs[i].addr, &sa.sin6_addr, 16);
		}
		addrs[i].family = ai.family;
	}
	e->len = n * sizeof(struct dns_addr);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int handle_udp(struct sock *sk, struct msghdr *msg, __u16 want_family)
{
	struct net_event e = {};
	struct udp_key key = {};
	void *name;
	__u64 now, *last;

	if (!sk || skip_current())
		return 0;

	/*
	 * Build the event on the stack and only touch the ring buffer once it
	 * passes the dedup check: most UDP sends are repeats.
	 */
	if (fill_sock(&e, sk) < 0)
		return 0;

	/* Unconnected sockets carry the destination in msg_name. */
	name = BPF_CORE_READ(msg, msg_name);
	if (name) {
		if (want_family == AF_INET) {
			struct sockaddr_in sin = {};
			bpf_probe_read_kernel(&sin, sizeof(sin), name);
			if (sin.sin_family != AF_INET)
				return 0;
			e.family = AF_INET;
			e.dport  = bpf_ntohs(sin.sin_port);
			__builtin_memset(e.daddr, 0, sizeof(e.daddr));
			__builtin_memcpy(e.daddr, &sin.sin_addr.s_addr, 4);
		} else {
			struct sockaddr_in6 sin6 = {};
			bpf_probe_read_kernel(&sin6, sizeof(sin6), name);
			if (sin6.sin6_family != AF_INET6)
				return 0;
			e.family = AF_INET6;
			e.dport  = bpf_ntohs(sin6.sin6_port);
			__builtin_memcpy(e.daddr, &sin6.sin6_addr, 16);
		}
	}

	if (e.dport == 0)
		return 0;
	/* ::ffff:a.b.c.d: udpv6_sendmsg goes on to call udp_sendmsg. */
	if (want_family == AF_INET6 && !*(__u64 *)e.daddr && *(__u32 *)&e.daddr[8] == bpf_htonl(0xffff))
		return 0;

	key.tgid   = current_pid_tgid() >> 32;
	key.dport  = e.dport;
	key.family = e.family;
	__builtin_memcpy(key.daddr, e.daddr, 16);

	now  = bpf_ktime_get_boot_ns();
	last = bpf_map_lookup_elem(&udp_seen, &key);
	if (last && now - *last < UDP_DEDUP_NS)
		return 0;
	bpf_map_update_elem(&udp_seen, &key, &now, BPF_ANY);

	fill_hdr(&e.hdr, EVENT_NET);
	e.dir      = NET_UDP;
	e.protocol = IPPROTO_UDP;
	if (bpf_ringbuf_output(&events, &e, sizeof(e), 0))
		bump_drop();
	return 0;
}

/* Not on the LSM hook socket_sendmsg: it runs before an unbound socket gets
 * its source port. */
SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(handle_udp_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return handle_udp(sk, msg, AF_INET);
}

SEC("kprobe/udpv6_sendmsg")
int BPF_KPROBE(handle_udpv6_sendmsg, struct sock *sk, struct msghdr *msg)
{
	return handle_udp(sk, msg, AF_INET6);
}
