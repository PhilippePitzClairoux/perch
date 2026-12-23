// Package probe loads the eBPF programs, attaches them and decodes the
// events they produce into the types in package event.
package probe

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -D__TARGET_ARCH_x86 -fms-extensions -Wno-microsoft-anon-tag -Wno-missing-declarations" -target amd64 -type event_hdr -type exec_event -type exit_event -type fork_event -type syscall_event -type arg_strs -type sysret_event -type module_event -type net_event -type file_event -type path_key -type event_type -type net_dir -type watch_flags -type path_mode -type file_op -type file_op_kind -type file_hook -type security_op -type security_event -type bpf_event -type dns_event -type dns_addr -type dns_kind perch ../../bpf/perch.bpf.c -- -I../../bpf
//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -D__TARGET_ARCH_x86 -fms-extensions -Wno-microsoft-anon-tag -Wno-missing-declarations" -target amd64 -type event_hdr -type enforce_event -type enforce_action -type inode_key enforce ../../bpf/enforce.bpf.c -- -I../../bpf
