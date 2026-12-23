package probe

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// coreObjects are the maps, and the programs that have no LSM form.
type coreObjects struct {
	perchMaps
	HandleExec       *ebpf.Program `ebpf:"handle_exec"`
	HandleExit       *ebpf.Program `ebpf:"handle_exit"`
	HandleFork       *ebpf.Program `ebpf:"handle_fork"`
	HandleSysEnter   *ebpf.Program `ebpf:"handle_sys_enter"`
	HandleSysExit    *ebpf.Program `ebpf:"handle_sys_exit"`
	HandleModuleLoad *ebpf.Program `ebpf:"handle_module_load"`
	HandleTcpConnect *ebpf.Program `ebpf:"handle_tcp_connect"`
	HandleAccept     *ebpf.Program `ebpf:"handle_accept"`
	GetaddrinfoEnter *ebpf.Program `ebpf:"getaddrinfo_enter"`
	GetaddrinfoExit  *ebpf.Program `ebpf:"getaddrinfo_exit"`
}

func (o *coreObjects) programs() []*ebpf.Program {
	return []*ebpf.Program{o.HandleExec, o.HandleExit, o.HandleFork, o.HandleSysEnter, o.HandleSysExit,
		o.HandleModuleLoad, o.HandleTcpConnect, o.HandleAccept, o.GetaddrinfoEnter, o.GetaddrinfoExit}
}

// hook is something to observe, with an LSM program if there is one and the
// programs to use otherwise.
type hook struct {
	name     string
	lsm      string // "" if there is no LSM hook for it
	fallback []string
}

// dual names the two programs that OBSERVE() in perch.bpf.c defines.
func dual(name string) hook { return hook{name, "lsm_" + name, []string{"trace_" + name}} }

var hooks = []hook{
	dual("open"), dual("unlink"), dual("rename"), dual("link"), dual("symlink"), dual("mknod"),
	dual("chmod"), dual("chown"), dual("truncate"), dual("setxattr"), dual("set_acl"),
	{"utimes", "", []string{"trace_utimes"}},
	dual("process_access"), dual("raw_socket"), dual("unix_connect"), dual("userns"), dual("bpf"), dual("read_file"),
	{"listen", "lsm_listen", []string{"handle_listen"}},
	{"udp send", "", []string{"handle_udp_sendmsg", "handle_udpv6_sendmsg"}}, // see perch.bpf.c
}

// dnsHooks report DNS lookups.
var dnsHooks = []hook{
	{"dns question", "", []string{"dns_udp_send", "dns_udpv6_send"}},
	{"dns answer", "", []string{"dns_udp_recv", "dns_udpv6_recv"}},
	{"dns over tcp", "", []string{"dns_tcp_send", "dns_tcp_recv"}},
}

// kprobes are the fallback programs that are not fentry ones.
var kprobes = map[string]string{
	"handle_listen": "inet_listen", "handle_udp_sendmsg": "udp_sendmsg", "handle_udpv6_sendmsg": "udpv6_sendmsg",
}

// attachHooks attaches every hook, as an LSM program where possible. Each is
// loaded on its own, so that one the kernel lacks only disables itself.
func (p *Probe) attachHooks(spec *ebpf.CollectionSpec, maps map[string]*ebpf.Map, useLSM, dns bool) {
	attach := func(name string) error {
		l, err := attachOne(spec, maps, name)
		if err == nil {
			p.links = append(p.links, l)
		}
		return err
	}
	if useLSM {
		ok, err := p.lsmRuns(spec, maps)
		if !ok {
			slog.Info("the BPF LSM is not enabled in this kernel (boot with lsm=...,bpf); using fentry and kprobes instead", "err", err)
		}
		useLSM = ok
	}
	all := hooks
	if dns {
		all = append(slices.Clip(all), dnsHooks...)
	}
	for _, h := range all {
		if useLSM && h.lsm != "" {
			err := attach(h.lsm)
			if err == nil {
				p.LSMHooks++
				continue
			}
			slog.Debug("LSM hook not attached, using the fallback", "hook", h.name, "err", err)
		}
		for _, name := range h.fallback {
			if err := attach(name); err != nil {
				slog.Warn("optional probe not attached", "probe", h.name, "err", err)
				continue
			}
			p.TraceHooks++
		}
	}
}

// lsmRuns reports whether the kernel really calls BPF LSM programs.
func (p *Probe) lsmRuns(spec *ebpf.CollectionSpec, maps map[string]*ebpf.Map) (bool, error) {
	l, err := attachOne(spec, maps, "lsm_check")
	if err != nil {
		return false, err
	}
	defer l.Close()
	f, err := os.Open("/dev/null")
	if err != nil {
		return false, err
	}
	f.Close()
	var seen uint32
	err = p.objs.LsmSeen.Lookup(uint32(0), &seen)
	return seen != 0, err
}

// attachOne loads one program of spec, sharing maps, and attaches it.
func attachOne(spec *ebpf.CollectionSpec, maps map[string]*ebpf.Map, name string) (link.Link, error) {
	one := spec.Copy()
	for n := range one.Programs {
		if n != name {
			delete(one.Programs, n)
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{MapReplacements: maps})
	if err != nil {
		if ve := (*ebpf.VerifierError)(nil); errors.As(err, &ve) {
			return nil, fmt.Errorf("%s verifier: %+v", name, ve)
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	defer coll.Close() // the link keeps the program
	prog := coll.Programs[name]
	switch {
	case prog == nil:
		return nil, fmt.Errorf("no program %s", name)
	case prog.Type() == ebpf.LSM:
		return link.AttachLSM(link.LSMOptions{Program: prog})
	case kprobes[name] != "":
		return link.Kprobe(kprobes[name], prog, nil)
	}
	return link.AttachTracing(link.TracingOptions{Program: prog})
}
