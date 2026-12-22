/* Triggers for security-events-test.sh. Each case runs in a process named
 * after it. Prints "name result". usage: cases DIR */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static char *dir;
static pid_t victim;

static char *in(const char *name)
{
	static char buf[4][512];
	static int i;
	char *p = buf[i++ % 4];

	snprintf(p, 512, "%s/%s", dir, name);
	return p;
}

static int procfile(const char *name, int flags)
{
	char p[64];

	snprintf(p, sizeof(p), "/proc/%d/%s", victim, name);
	return open(p, flags);
}

static int c_procmem(void) { return procfile("mem", O_RDWR); }
static int c_getfd(void)
{
	int fd = syscall(SYS_pidfd_open, victim, 0);

	return fd < 0 ? fd : syscall(SYS_pidfd_getfd, fd, 0, 0);
}
static int c_ptrace(void)
{
	int r = ptrace(PTRACE_ATTACH, victim, 0, 0);

	if (!r) {
		waitpid(victim, 0, 0);
		ptrace(PTRACE_DETACH, victim, 0, 0);
	}
	return r;
}
static int c_procstat(void) { return procfile("stat", O_RDONLY); }

static int c_disk(void)
{
	return mknod(in("innocent"), S_IFBLK | 0600, makedev(7, 0)) ?: open(in("innocent"), O_RDONLY);
}
static int c_physmem(void)
{
	return mknod(in("memory"), S_IFCHR | 0600, makedev(1, 1)) ?: open(in("memory"), O_RDONLY);
}
static int c_devnull(void) { return open("/dev/null", O_RDWR); }

static int c_packet(void) { return socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(3)); }
static int c_rawip(void) { return socket(AF_INET, SOCK_RAW, IPPROTO_ICMP); }
static int c_tcpsock(void) { return socket(AF_INET, SOCK_STREAM, 0); }

static int unix_to(const char *path)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
	return connect(fd, (void *)&a, sizeof(a));
}
static int c_dockersock(void) { return unix_to("/var/run/docker.sock"); }
static int c_dockerlink(void)
{
	return symlink("/run/docker.sock", in("s")) ?: unix_to(in("s"));
}

static int c_unshare(void) { return unshare(CLONE_NEWUSER); }
static int c_cloneuser(void)
{
	int pid = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);

	if (!pid)
		_exit(0);
	return pid;
}
static int c_plainfork(void)
{
	int pid = fork();

	if (!pid)
		_exit(0);
	return pid;
}

static int c_bpfprog(void)
{
	struct bpf_insn insns[] = {{.code = 0xb7}, {.code = 0x95}};
	union bpf_attr a = {.prog_type = BPF_PROG_TYPE_SOCKET_FILTER, .insn_cnt = 2,
			    .insns = (unsigned long)insns, .license = (unsigned long)"GPL"};

	strcpy(a.prog_name, "evprog");
	return syscall(SYS_bpf, BPF_PROG_LOAD, &a, sizeof(a));
}

static int c_module(void)
{
	int fd = open(in("evil.ko"), O_CREAT | O_RDWR, 0600);

	if (write(fd, "not a module", 12) != 12)
		return -1;
	close(fd);
	fd = open(in("evil.ko"), O_RDONLY);
	return syscall(SYS_finit_module, fd, "", 0); /* fails, after it was read */
}

static int c_listen4(void) { return listen(socket(AF_INET, SOCK_STREAM, 0), 1); }
static int c_listenunix(void)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "\0evlisten"};
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	return bind(fd, (void *)&a, 12) ?: listen(fd, 1);
}

static int udp(int family, const char *ip, int port, int conn)
{
	struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(port)};
	struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
	int fd = socket(family, SOCK_DGRAM, 0), v4 = inet_pton(AF_INET, ip, &a4.sin_addr);
	void *a = v4 ? (void *)&a4 : &a6;
	int len = v4 ? sizeof(a4) : sizeof(a6);

	if (!v4)
		inet_pton(AF_INET6, ip, &a6.sin6_addr);
	if (!conn)
		return sendto(fd, "x", 1, 0, a, len);
	return connect(fd, a, len) ?: send(fd, "x", 1, 0);
}
static int c_udp4(void) { return udp(AF_INET, "127.0.0.1", 7001, 0); }
static int c_udp4conn(void) { return udp(AF_INET, "127.0.0.1", 7002, 1); }
static int c_udp6(void) { return udp(AF_INET6, "::1", 7003, 0); }
static int c_udpmapped(void) { return udp(AF_INET6, "::ffff:127.0.0.1", 7004, 0); }
static int c_udpmapconn(void) { return udp(AF_INET6, "::ffff:127.0.0.1", 7006, 1); }
static int c_udp4on6(void) { return udp(AF_INET6, "127.0.0.1", 7005, 0); }

#define C(name) {#name, c_##name}
static struct {
	const char *name;
	int (*fn)(void);
} cases[] = {C(procmem), C(getfd), C(ptrace), C(procstat), C(disk), C(physmem), C(devnull), C(packet), C(rawip),
	     C(tcpsock), C(dockersock), C(dockerlink), C(unshare), C(cloneuser), C(plainfork), C(bpfprog), C(module),
	     C(listen4), C(listenunix), C(udp4), C(udp4conn), C(udp6), C(udpmapped), C(udpmapconn),
	     C(udp4on6)};

int main(int argc, char **argv)
{
	dir = argv[1];
	victim = fork();
	if (!victim) {
		prctl(PR_SET_NAME, "victim");
		for (;;)
			pause();
	}
	usleep(50000);
	for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
		if (!fork()) {
			prctl(PR_SET_NAME, cases[i].name);
			errno = 0;
			int r = cases[i].fn();

			printf("%s %s\n", cases[i].name, r < 0 ? strerrorname_np(errno) : "ok");
			fflush(stdout);
			_exit(0);
		}
		wait(0);
	}
	kill(victim, SIGKILL);
	return 0;
}
