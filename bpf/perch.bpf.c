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
 *                                            EVENT_FILE (sensitive path opens)
 *   tp_btf     sys_exit                   -> EVENT_SYSRET, for reported calls
 *   raw_tp     module_load                -> EVENT_MODULE
 *   kprobe     tcp_connect                -> EVENT_NET (connect)
 *   kretprobe  inet_csk_accept            -> EVENT_NET (accept)
 *   kprobe     inet_listen                -> EVENT_NET (listen)
 *   kprobe     udp_sendmsg/udpv6_sendmsg  -> EVENT_NET (udp, deduped)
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

static __always_inline __u64 sys_arg(struct pt_regs *regs, __u8 i)
{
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
static __always_inline void copy_strs(struct arg_strs *s, struct pt_regs *regs, __u32 flags)
{
	__u32 n = 0;

	s->read = 0;
	for (int i = 0; i < 6 && n < SYSCALL_STRS; i++) {
		char *dst = s->str[n & (SYSCALL_STRS - 1)];
		long len = -1;

		if (i == 0 && (flags & WATCH_FD0))
			len = fd_name(dst, SYSCALL_STR_LEN, (__u32)sys_arg(regs, 0));
		else if (flags & (WATCH_STR << i))
			len = bpf_probe_read_user_str(dst, SYSCALL_STR_LEN, (void *)sys_arg(regs, i));
		if (len > 0) {
			s->read |= 1 << i;
			n++;
		}
	}
}

/* Reads path argument i into scratch slot and returns its prefix mode, or 0
 * if it is not under a sensitive prefix. */
static __always_inline __u8 match_path(struct pt_regs *regs, __u8 i, __u32 slot, struct path_key **out)
{
	struct path_key *key;
	__u8 *mode;

	*out = 0;
	if (i == ARG_NONE)
		return 0;
	key = bpf_map_lookup_elem(&path_scratch, &slot);
	if (!key)
		return 0;
	key->path[0] = 0;
	*out = key;
	if (bpf_probe_read_user_str(key->path, sizeof(key->path), (const char *)sys_arg(regs, i)) <= 0) {
		key->path[0] = 0;
		return 0;
	}
	key->prefixlen = PATH_LEN * 8;
	mode = bpf_map_lookup_elem(&sensitive_paths, key);
	return mode ? *mode : 0;
}

/* Reports path-taking syscalls (opens, unlink, rename, chmod, ...) on
 * sensitive prefixes. */
static __always_inline void check_file_op(struct pt_regs *regs, __u32 nr, struct file_op *op)
{
	struct path_key *k1, *k2;
	struct file_event *e;
	__u8 mode;
	int flags = 0;
	bool write;

	mode = match_path(regs, op->path_arg, 0, &k1);
	mode |= match_path(regs, op->path2_arg, 1, &k2);
	if (!mode)
		return;

	/* Only matched paths get here, so the flags are read rarely. */
	if (op->kind == FOP_OPEN_HOW) {
		/* struct open_how *; flags is its first member. */
		__u64 f = 0;
		bpf_probe_read_user(&f, sizeof(f), (void *)sys_arg(regs, op->flags_arg));
		flags = (int)f;
	} else if (op->flags_arg != ARG_NONE) {
		flags = (int)sys_arg(regs, op->flags_arg);
	}
	write = op->kind == FOP_MODIFY || (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC));
	/* PATH_WRITE prefixes only matter for modifications. */
	if (!(mode & PATH_ANY) && !write)
		return;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return;
	}

	fill_hdr(&e->hdr, EVENT_FILE);
	e->nr     = nr;
	e->flags  = flags;
	e->mode   = op->mode_arg != ARG_NONE ? (__u32)sys_arg(regs, op->mode_arg) : 0;
	e->modify = op->kind == FOP_MODIFY;
	for (int i = 0; i < 6; i++)
		e->args[i] = sys_arg(regs, i);
	e->path[0] = 0;
	e->path2[0] = 0;
	if (k1)
		__builtin_memcpy(e->path, k1->path, sizeof(e->path));
	if (k2)
		__builtin_memcpy(e->path2, k2->path, sizeof(e->path2));
	bpf_ringbuf_submit(e, 0);
	await_return(nr, 0);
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
	struct file_op *op;
	__u32 nr = (__u32)id;
	__u32 tgid, *watch, missing;
	__u64 *cnt, one = 1;

	if (nr >= MAX_SYSCALLS)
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

	op = bpf_map_lookup_elem(&file_ops, &nr);
	if (op && op->kind)
		check_file_op(regs, nr, op);

	watch = bpf_map_lookup_elem(&syscall_watch, &nr);
	if (!watch || !*watch)
		return 0;
	if (!(*watch & WATCH_EMIT) &&
	    !((*watch & WATCH_SELF0) && targets_self(PT_REGS_PARM1_CORE_SYSCALL(regs))) &&
	    !((*watch & WATCH_SELF1) && targets_self(PT_REGS_PARM2_CORE_SYSCALL(regs))))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}

	fill_hdr(&e->hdr, EVENT_SYSCALL);
	e->nr      = nr;
	e->args[0] = PT_REGS_PARM1_CORE_SYSCALL(regs);
	e->args[1] = PT_REGS_PARM2_CORE_SYSCALL(regs);
	e->args[2] = PT_REGS_PARM3_CORE_SYSCALL(regs);
	e->args[3] = PT_REGS_PARM4_CORE_SYSCALL(regs);
	e->args[4] = PT_REGS_PARM5_CORE_SYSCALL(regs);
	e->args[5] = PT_REGS_PARM6_CORE_SYSCALL(regs);
	copy_strs(&e->strs, regs, *watch);
	missing = (*watch / WATCH_STR) & ~e->strs.read;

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
	__u32 *watch;
	struct reported_call reported, *called;
	__u64 id;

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

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		bump_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EVENT_SYSRET);
	e->nr  = nr;
	e->ret = ret;
	/* The kernel has loaded them by now. */
	copy_strs(&e->strs, regs, reported.missing * WATCH_STR);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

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

SEC("kprobe/inet_listen")
int BPF_KPROBE(handle_listen, struct socket *sock, int backlog)
{
	return emit_sock(BPF_CORE_READ(sock, sk), NET_LISTEN, IPPROTO_TCP);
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
