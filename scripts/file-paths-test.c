// Ways to reach a sensitive file without naming it plainly. Run by
// file-paths-test.sh. Each case is a process named after the case.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#define SH "/etc/shadow"
static char T[200];

static char *f(const char*n){
	static char b[4][300];
	static int i;
	i=(i+1)&3;
	snprintf(b[i],300,"%s/%s",T,n);
	return b[i];
}

#define CASE(n, ...)                                                                   \
	if (fork() == 0) {                                                             \
		long r = -1;                                                           \
		prctl(PR_SET_NAME, n);                                                 \
		errno = 0;                                                             \
		{ __VA_ARGS__; }                                                       \
		printf("%s %s\n", n, r < 0 ? strerror(errno) : "ok");                  \
		fflush(stdout);                                                        \
		usleep(20000);                                                         \
		_exit(0);                                                              \
	} else                                                                         \
		wait(0)

static char *cold(const char*s){
	char*n=f("cold.txt");
	int d=open(n,O_CREAT|O_RDWR|O_TRUNC,0644);
	char pg[4096]={0};
	strcpy(pg,s);
	write(d,pg,4096);
	char*m=mmap(0,4096,PROT_READ,MAP_PRIVATE,d,0);
	close(d);
	return m;
}

static long i80(long n,long a,long b,long c,long d){
	long r;
	asm volatile("int $0x80":"=a"(r):"a"(n),"b"(a),"c"(b),"d"(c),"S"(d):"memory","r8","r9","r10","r11");
	if(r<0&&r>-4096){
		errno=-r;
		return -1;
	}
	return r;
}

static char*low(const char*s){
	char*m=mmap(0,4096,3,MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT,-1,0);
	strcpy(m,s);
	return m;
}

static long uring(int dfd,const char*p,int async){
	struct io_uring_params q={0};
	int u=syscall(SYS_io_uring_setup,4,&q);
	if(u<0)return -1;
	char*sq=mmap(0,q.sq_off.array+q.sq_entries*4+4096,3,MAP_SHARED|MAP_POPULATE,u,IORING_OFF_SQ_RING);
	struct io_uring_sqe*s=mmap(0,q.sq_entries*sizeof*s,3,MAP_SHARED|MAP_POPULATE,u,IORING_OFF_SQES);
	char*cq=(q.features&IORING_FEAT_SINGLE_MMAP)?sq:mmap(0,q.cq_off.cqes+q.cq_entries*16,3,MAP_SHARED|MAP_POPULATE,u,IORING_OFF_CQ_RING);
	memset(s,0,sizeof*s);
	s->opcode=IORING_OP_OPENAT;
	s->fd=dfd;
	s->addr=(long)p;
	s->open_flags=O_RDONLY;
	if(async)s->flags=IOSQE_ASYNC;
	((unsigned*)(sq+q.sq_off.array))[0]=0;
	__atomic_store_n((unsigned*)(sq+q.sq_off.tail),1,__ATOMIC_RELEASE);
	if(syscall(SYS_io_uring_enter,u,1,1,IORING_ENTER_GETEVENTS,0,0)<0)return -1;
	struct io_uring_cqe*c=(void*)(cq+q.cq_off.cqes);
	if(c->res<0){
		errno=-c->res;
		return -1;
	}
	return c->res;
}

static void ns(void){
	unshare(CLONE_NEWNS);
	mount("none","/",0,MS_REC|MS_PRIVATE,0);
}

int main(int c,char**v){ strcpy(T,v[1]); mkdir(f("sens"),0755); mkdir(f("m"),0755);
#define S(n) ({close(open(f("sens/" n),O_CREAT|O_RDWR,0644));})
	CASE("abs", r=open(SH,O_RDONLY));
	CASE("cold", char*p=cold(SH); r=open(p,O_RDONLY));
	CASE("reldir", int d=open("/etc",O_PATH); r=openat(d,"shadow",O_RDONLY));
	CASE("relcwd", chdir("/etc"); r=open("shadow",O_RDONLY));
	CASE("slashes", r=open("/etc//shadow",O_RDONLY));
	CASE("dotdot", r=open("/usr/../etc/shadow",O_RDONLY));
	CASE("symlink", unlink(f("l"));symlink(SH,f("l")); r=open(f("l"),O_RDONLY));
	CASE("procroot", r=open("/proc/self/root/etc/shadow",O_RDONLY));
	CASE("chroot", chroot("/etc");chdir("/"); r=open("/shadow",O_RDONLY));
	CASE("bind", ns(); mount("/etc",f("m"),0,MS_BIND,0); r=open(f("m/shadow"),O_RDONLY));
	CASE("opentree", int d=syscall(428,-100,"/etc",1); r=d<0?-1:openat(d,"shadow",O_RDONLY));
	CASE("uring", int d=open("/etc",O_PATH); r=uring(d,"shadow",0));
	CASE("uringasync", r=uring(-100,SH,1));
	CASE("int80", char*p=low(SH); r=i80(5,(long)p,0,0,0));
	CASE("failabs", setresuid(65534,65534,65534); r=open(SH,O_RDONLY));
	CASE("failcold", char*p=cold(SH); setresuid(65534,65534,65534); r=open(p,O_RDONLY));
	CASE("failint80", char*p=low(SH); setresuid(65534,65534,65534); r=i80(5,(long)p,0,0,0));
	S("a");S("b");S("c");S("d");S("e");S("g");S("h");
	chdir(f("sens"));
	CASE("wcreat", r=open("new",O_CREAT|O_WRONLY,0600));
	CASE("wtrunc", r=truncate("a",1));
	CASE("wchmod", r=chmod("a",0777));
	CASE("wfchmod", int d=open("a",O_PATH);char q[40];sprintf(q,"/proc/self/fd/%d",d); r=chmod(q,0755));
	CASE("wchown", r=chown("a",1,1));
	CASE("wutime", r=utimensat(AT_FDCWD,"a",0,0));
	CASE("wunlink", r=unlink("b"));
	CASE("wrename", r=rename("c","../c.out"));
	CASE("wrenamein", close(open(f("in"),O_CREAT|O_RDWR,0644)); r=rename("../in","in"));
	CASE("wlink", unlink("../d.out"); r=link("d","../d.out"));
	CASE("wsymlink", r=symlink("/x","sl"));
	CASE("wmknod", r=mknod("ff",S_IFIFO|0600,0));
	CASE("wxattrrel", r=setxattr("a","user.y","1",1,0));
	CASE("wfxattr", int d=open("a",O_RDONLY); r=fsetxattr(d,"user.z","1",1,0));
	CASE("acl", struct{int v;struct{short t,p;int id;}e[5];} a={2,{{1,6,-1},{2,4,1},{4,4,-1},{16,4,-1},{32,0,-1}}}; r=setxattr("a","system.posix_acl_access",&a,sizeof a,0));
	CASE("handleshm", mkdir("/dev/shm/evh",0755);close(open("/dev/shm/evh/a",O_CREAT|O_RDWR,0600));char b[200]={0};struct file_handle*h=(void*)b;h->handle_bytes=128;int m;int d=open("/dev/shm",O_RDONLY); r=name_to_handle_at(d,"evh/a",h,&m,0); if(!r) r=open_by_handle_at(d,h,O_RDONLY));
	CASE("wxattrabs", r=setxattr(f("sens/a"),"user.x","1",1,0));
}
