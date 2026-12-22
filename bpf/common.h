/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Helpers shared by the eBPF objects (perch.bpf.c, enforce.bpf.c):
 * configuration globals, pid namespace translation and event headers.
 * Each object gets its own copy of the globals; userspace sets both.
 */
#ifndef __PERCH_COMMON_H
#define __PERCH_COMMON_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "perch.h"

/* Set from userspace before load: our own tgid, so we do not monitor ourselves. */
const volatile __u32 self_tgid = 0;

/*
 * PID namespace of the monitor. When it runs inside a container (non-init
 * pid namespace), all pids are reported as seen from that namespace so they
 * match /proc. Zero means init namespace: use global pids directly.
 */
const volatile __u64 pidns_dev = 0;
const volatile __u64 pidns_ino = 0;

#define MAX_PIDNS_LEVEL 8

/* Translate a struct pid to a number in the monitor's pid namespace (0 if
 * the pid is not visible there). */
static __always_inline __u32 ns_pid(struct pid *pid)
{
	unsigned int level;

	if (!pid)
		return 0;
	if (!pidns_ino)
		return BPF_CORE_READ(pid, numbers[0].nr);

	level = BPF_CORE_READ(pid, level);
	for (int i = 0; i < MAX_PIDNS_LEVEL; i++) {
		struct upid up = {};

		if (i > level)
			break;
		bpf_core_read(&up, sizeof(up), &pid->numbers[i]);
		if (BPF_CORE_READ(up.ns, ns.inum) == (unsigned int)pidns_ino)
			return up.nr;
	}
	return 0;
}

static __always_inline __u32 task_tgid_ns(struct task_struct *t)
{
	if (!pidns_ino)
		return BPF_CORE_READ(t, tgid);
	return ns_pid(BPF_CORE_READ(t, group_leader, thread_pid));
}

static __always_inline __u32 task_pid_ns(struct task_struct *t)
{
	if (!pidns_ino)
		return BPF_CORE_READ(t, pid);
	return ns_pid(BPF_CORE_READ(t, thread_pid));
}

/*
 * tgid<<32 | tid of current, in the monitor's pid namespace. Returns 0 for
 * tasks not visible from that namespace (e.g. host processes and kernel
 * threads when we run in a container). Their events are dropped: falling
 * back to global pids would collide with namespaced pids, and such
 * processes can't be looked up in our /proc anyway.
 */
static __always_inline __u64 current_pid_tgid(void)
{
	struct bpf_pidns_info ns = {};

	if (!pidns_ino)
		return bpf_get_current_pid_tgid();
	if (bpf_get_ns_current_pid_tgid(pidns_dev, pidns_ino, &ns, sizeof(ns))) {
		/* The helper only knows tasks whose own namespace is ours. Those
		 * in a child namespace (containers) still have a pid here. */
		struct task_struct *t = (struct task_struct *)bpf_get_current_task();
		__u32 tgid = task_tgid_ns(t);

		return tgid ? ((__u64)tgid << 32) | task_pid_ns(t) : 0;
	}
	return ((__u64)ns.tgid << 32) | ns.pid;
}

static __always_inline void fill_hdr(struct event_hdr *h, __u32 type)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 id = current_pid_tgid();
	__u64 ug = bpf_get_current_uid_gid();

	h->type      = type;
	h->pid       = id >> 32;
	h->tid       = (__u32)id;
	h->ppid      = task_tgid_ns(BPF_CORE_READ(task, real_parent));
	h->uid       = (__u32)ug;
	h->euid      = BPF_CORE_READ(task, cred, euid.val);
	h->ts_ns     = bpf_ktime_get_boot_ns();
	h->cgroup_id = bpf_get_current_cgroup_id();
	bpf_get_current_comm(h->comm, sizeof(h->comm));
}

/* True for events we never report: our own, and tasks outside our pidns. */
static __always_inline bool skip_current(void)
{
	__u32 tgid = current_pid_tgid() >> 32;

	return tgid == 0 || tgid == self_tgid;
}

/*
 * Count of events the kernel could not deliver because the ring buffer was
 * full (bpf_ringbuf_reserve/-output failed). Userspace reads and sums this
 * per interval to detect a blind spot caused by overload or a flood. Each
 * BPF object gets its own copy; userspace reads both.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ringbuf_drops SEC(".maps");

static __always_inline void bump_drop(void)
{
	__u32 k = 0;
	__u64 *v = bpf_map_lookup_elem(&ringbuf_drops, &k);

	if (v)
		(*v)++; /* per-CPU: no atomic needed */
}

#endif /* __PERCH_COMMON_H */
