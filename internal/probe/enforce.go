package probe

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/philonitor/philonitor/internal/event"
)

// EnforceConfig selects the enforcement hooks to attach.
type EnforceConfig struct {
	// Block attaches the exec/mmap hooks that deny blocked images.
	Block bool
	// Protect attaches the hooks that shield the monitor: signals, ptrace
	// and writes to its protected files.
	Protect bool
}

// Enforcer owns the BPF LSM programs of bpf/enforce.bpf.c.
type Enforcer struct {
	objs  enforceMaps
	progs []*ebpf.Program
	links []link.Link
	// Skipped lists hooks that could not be attached on this kernel.
	Skipped  []string
	reader   *ringbuf.Reader
	bootTime time.Time
}

// LSMAvailable reports whether the running kernel has BPF in its active
// LSM list, which the enforcement hooks need. If securityfs is not mounted
// the answer is unknown and attaching is attempted anyway.
func LSMAvailable() (ok bool, known bool) {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false, false
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), ",") {
		if l == "bpf" {
			return true, true
		}
	}
	return false, true
}

// LoadEnforcer loads and attaches the selected LSM programs.
func LoadEnforcer(cfg EnforceConfig) (*Enforcer, error) {
	if ok, known := LSMAvailable(); known && !ok {
		return nil, errors.New("the kernel's active LSMs do not include bpf (boot with lsm=...,bpf)")
	}
	spec, err := loadEnforce()
	if err != nil {
		return nil, fmt.Errorf("load enforce spec: %w", err)
	}
	if err := setCommon(spec, false); err != nil {
		return nil, err
	}
	e := &Enforcer{bootTime: BootTime()}
	if err := spec.LoadAndAssign(&e.objs, nil); err != nil {
		return nil, fmt.Errorf("load enforce maps: %w", err)
	}
	maps := map[string]*ebpf.Map{
		"enforce_events": e.objs.EnforceEvents, "blocked_inodes": e.objs.BlockedInodes,
		"protected_inodes": e.objs.ProtectedInodes, "ringbuf_drops": e.objs.RingbufDrops,
	}
	// Each hook is loaded and attached on its own, so a hook the kernel
	// cannot resolve (e.g. an ambiguous BTF symbol) only disables itself.
	attach := func(name string) error {
		one := spec.Copy()
		for n := range one.Programs {
			if n != name {
				delete(one.Programs, n)
			}
		}
		coll, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{MapReplacements: maps})
		if err != nil {
			var ve *ebpf.VerifierError
			if errors.As(err, &ve) {
				return fmt.Errorf("%s verifier: %+v", name, ve)
			}
			return fmt.Errorf("%s: %w", name, err)
		}
		prog := coll.DetachProgram(name)
		coll.Close()
		l, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			prog.Close()
			return fmt.Errorf("attach %s: %w", name, err)
		}
		e.progs = append(e.progs, prog)
		e.links = append(e.links, l)
		return nil
	}
	if cfg.Block {
		if err := attach("deny_exec"); err != nil {
			e.Close()
			return nil, err
		}
		if err := attach("deny_mmap"); err != nil {
			e.Skipped = append(e.Skipped, err.Error())
			if err := attach("deny_open"); err != nil {
				e.Skipped = append(e.Skipped, err.Error())
			}
		}
	}
	if cfg.Protect {
		for _, name := range []string{"protect_kill", "protect_ptrace", "protect_open", "protect_unlink",
			"protect_rename", "protect_truncate"} {
			if err := attach(name); err != nil {
				e.Skipped = append(e.Skipped, err.Error())
			}
		}
		if len(e.links) == 0 {
			e.Close()
			return nil, fmt.Errorf("no protection hook could be attached: %s", strings.Join(e.Skipped, "; "))
		}
	}
	e.reader, err = ringbuf.NewReader(e.objs.EnforceEvents)
	if err != nil {
		e.Close()
		return nil, fmt.Errorf("enforce ringbuf reader: %w", err)
	}
	return e, nil
}

// Inode identifies a file for the enforcement maps.
type Inode struct {
	Dev  uint64 // kernel encoding, see KernelDev
	Ino  uint64
	Size uint64 // blocked images only; 0 matches any size
}

// InodeOf stats path (following symlinks) and returns its Inode.
func InodeOf(path string) (Inode, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return Inode{}, err
	}
	return Inode{Dev: KernelDev(st.Dev), Ino: st.Ino, Size: uint64(st.Size)}, nil
}

func (in Inode) key() enforceInodeKey { return enforceInodeKey{Dev: in.Dev, Ino: in.Ino} }

// Block makes the kernel refuse to execute or map the file as code.
func (e *Enforcer) Block(in Inode) error { return e.objs.BlockedInodes.Put(in.key(), in.Size) }

// Unblock reverses Block.
func (e *Enforcer) Unblock(in Inode) error {
	err := e.objs.BlockedInodes.Delete(in.key())
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// Protect denies writes, truncation, unlink and rename of the file to every
// process but the monitor.
func (e *Enforcer) Protect(in Inode) error { return e.objs.ProtectedInodes.Put(in.key(), uint8(1)) }

// IsProtected reports whether the file's inode is still in the protected map.
// Used by the integrity reseal to detect entries flushed by an attacker.
func (e *Enforcer) IsProtected(in Inode) bool {
	var v uint8
	return e.objs.ProtectedInodes.Lookup(in.key(), &v) == nil
}

// IsBlocked reports whether the file's inode is still in the blocked map.
func (e *Enforcer) IsBlocked(in Inode) bool {
	var v uint64
	return e.objs.BlockedInodes.Lookup(in.key(), &v) == nil
}

// Unprotect reverses Protect.
func (e *Enforcer) Unprotect(in Inode) error {
	err := e.objs.ProtectedInodes.Delete(in.key())
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// ProgramIDs returns the kernel ids of the attached programs, for integrity checks.
func (e *Enforcer) ProgramIDs() []ebpf.ProgramID { return linkProgramIDs(e.links) }

// Close detaches the hooks. It unblocks Run.
func (e *Enforcer) Close() error {
	if e.reader != nil {
		e.reader.Close()
	}
	for _, l := range e.links {
		l.Close()
	}
	for _, p := range e.progs {
		p.Close()
	}
	return e.objs.Close()
}

// Run reads enforcement events and sends them to out until Close is called.
func (e *Enforcer) Run(out chan<- event.Event) error {
	var rec ringbuf.Record
	for {
		if err := e.reader.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("enforce ringbuf read: %w", err)
		}
		var ev enforceEnforceEvent
		if err := load(rec.RawSample, &ev); err != nil {
			continue
		}
		// enforceEventHdr and philonitorEventHdr are the same C struct.
		h := (*philonitorEventHdr)(unsafe.Pointer(&ev.Hdr))
		out <- &event.Enforce{
			Header: header(e.bootTime, h),
			Action: event.EnforceAction(ev.Action),
			Arg:    ev.Arg,
			Dev:    ev.Dev,
			Ino:    ev.Ino,
			Target: ev.Target,
			Name:   cstr(ev.Name[:]),
		}
	}
}

func linkProgramIDs(links []link.Link) []ebpf.ProgramID {
	var ids []ebpf.ProgramID
	for _, l := range links {
		if info, err := l.Info(); err == nil {
			ids = append(ids, info.Program)
		}
	}
	return ids
}
