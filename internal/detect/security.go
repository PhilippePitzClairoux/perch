package detect

import (
	"fmt"
	"strings"

	"github.com/perch/perch/internal/event"
)

// ContainerSockets are the sockets that control a container runtime. Whoever
// can use one is root on the host. The short forms are the same files seen
// through a bind mount from /run, which is a file system of its own.
var ContainerSockets = []string{
	"/run/docker.sock", "/var/run/docker.sock", "/docker.sock",
	"/run/containerd/containerd.sock", "/var/run/containerd/containerd.sock", "/containerd/containerd.sock",
	"/run/crio/crio.sock", "/var/run/crio/crio.sock", "/crio/crio.sock",
	"/run/podman/podman.sock", "/podman/podman.sock",
}

// processMemoryRule covers the ways into another process that are not calls of
// ptrace or process_vm_*, which have their own rules.
type processMemoryRule struct{}

func (processMemoryRule) Meta() Meta {
	return Meta{ID: "PROCESS_MEMORY_ACCESS", Name: "Access to the memory of another process", Severity: SevHigh,
		MITRE: []string{"T1055.009", "T1003.007"}}
}

func (processMemoryRule) OnSecurity(c *Ctx, e *event.Security) *Finding {
	if e.Op != event.ProcessAccess {
		return nil
	}
	switch e.Syscall {
	case "ptrace", "process_vm_readv", "process_vm_writev":
		return nil
	}
	f := &Finding{Message: fmt.Sprintf("%s got access to the memory of %s(%d) through %s", e.Comm, e.TargetComm, e.Target, e.Syscall),
		Key: fmt.Sprintf("%d|%d", e.PID, e.Target)}
	if t, ok := c.Procs.Get(e.Target); debuggers[imageName(e.Comm)] || ok && t.PPID == e.PID {
		f.Severity = SevLow // a debugger, or a process and its own child
	}
	return f
}

var diskTools = set("systemd-udevd", "udevadm", "(udev-worker)", "blkid", "lsblk", "fdisk", "cfdisk", "sfdisk", "gdisk", "sgdisk",
	"parted", "partprobe", "partx", "gparted", "gpartedbin", "badblocks", "e2fsck", "resize2fs", "tune2fs", "dumpe2fs", "e2label",
	"mke2fs", "btrfs", "xfs_repair", "xfs_growfs", "xfs_db", "zpool", "zfs", "zed", "lvm", "dmsetup", "dmeventd", "mdadm", "cryptsetup",
	"mount", "umount", "swapon", "swapoff", "mkswap", "losetup", "blockdev", "fstrim", "wipefs", "smartctl", "smartd", "hdparm",
	"nvme", "sg_inq", "multipathd", "multipath", "iscsid", "udisksd", "snapd", "grub-probe", "grub-install", "grub-mkconfig",
	"os-prober", "blkdeactivate", "eject", "dockerd", "containerd", "fwupd", "thermald", "dmidecode", "Xorg")

type rawDeviceRule struct{}

func (rawDeviceRule) Meta() Meta {
	return Meta{ID: "RAW_DEVICE_ACCESS", Name: "Direct access to a disk or physical memory", Severity: SevHigh,
		MITRE: []string{"T1006", "T1561"}}
}

func (rawDeviceRule) OnSecurity(c *Ctx, e *event.Security) *Finding {
	if e.Op != event.DeviceOpen {
		return nil
	}
	comm := imageName(e.Comm)
	if e.Container == nil && (diskTools[comm] || strings.HasPrefix(comm, "mkfs") || strings.HasPrefix(comm, "fsck") ||
		strings.HasPrefix(comm, "systemd-") || strings.HasPrefix(comm, "qemu-")) {
		return nil
	}
	what, how := "physical memory", "reading"
	if e.Disk {
		what = "disk"
	}
	if e.Write() {
		how = "writing"
	}
	return &Finding{Message: fmt.Sprintf("%s opened %s %s (%s) for %s, past the permissions of its files", e.Comm, what, e.Object, e.Device, how),
		Key: fmt.Sprintf("%d|%s|%s", e.PID, e.Device, how)}
}

var rawSocketUsers = set("ping", "ping6", "fping", "arping", "traceroute", "tracepath", "mtr", "mtr-packet", "dhclient", "dhcpcd",
	"udhcpc", "dhcpd", "dnsmasq", "NetworkManager", "nm-dispatcher", "wpa_supplicant", "hostapd", "iwd", "lldpd", "lldpad",
	"avahi-daemon", "avahi-autoipd", "keepalived", "bird", "zebra", "ospfd", "radvd", "ndisc6", "rdisc6", "iptables", "ip6tables",
	"ebtables", "xtables-nft-mul", "xtables-legacy-", "ipset", "dockerd", "containerd", "charon", "chronyd", "strongswan")

type rawSocketRule struct{}

func (rawSocketRule) Meta() Meta {
	return Meta{ID: "RAW_SOCKET", Name: "Raw network socket (sniffing or forged packets)", Severity: SevMedium,
		MITRE: []string{"T1040", "T1205.002"}}
}

func (rawSocketRule) OnSecurity(c *Ctx, e *event.Security) *Finding {
	comm := imageName(e.Comm)
	if e.Op != event.RawSocket || rawSocketUsers[comm] || strings.HasPrefix(comm, "systemd-") {
		return nil
	}
	return &Finding{Message: fmt.Sprintf("%s opened a raw %s socket", e.Comm, e.FamilyName()),
		Key: fmt.Sprintf("%d|%s", e.PID, e.FamilyName())}
}

var containerClients = set("docker", "dockerd", "docker-compose", "docker-buildx", "docker-init", "buildkitd", "containerd", "ctr",
	"nerdctl", "crictl", "crio", "kubelet", "podman", "conmon", "buildah", "skopeo")

type containerSocketRule struct{}

func (containerSocketRule) Meta() Meta {
	return Meta{ID: "CONTAINER_SOCKET_ACCESS", Name: "Use of a container runtime socket", Severity: SevMedium,
		MITRE: []string{"T1610", "T1611"}}
}

func (containerSocketRule) OnSecurity(c *Ctx, e *event.Security) *Finding {
	if e.Op != event.SocketAccess {
		return nil
	}
	f := &Finding{Message: fmt.Sprintf("%s connected to %s", e.Comm, e.Object), Key: fmt.Sprintf("%d|%s", e.PID, e.Object)}
	if e.Container != nil {
		// Any client: this is how to get from a container to the host.
		f.Severity = SevHigh
		f.Message = fmt.Sprintf("%s connected to the container runtime (%s) from inside a container", e.Comm, e.Object)
		return f
	}
	comm := imageName(e.Comm)
	if containerClients[comm] || strings.HasPrefix(comm, "containerd-shim") || strings.HasPrefix(comm, "docker-") {
		return nil
	}
	return f
}

// usernsRule has no allowlist on purpose. Browsers, sandboxes and container
// tools set it off all the time; exclusions are the place to tune that out.
type usernsRule struct{}

func (usernsRule) Meta() Meta {
	return Meta{ID: "USERNS_CREATE", Name: "User namespace created", Severity: SevMedium,
		MITRE: []string{"T1068", "T1611"}}
}

func (usernsRule) OnSecurity(c *Ctx, e *event.Security) *Finding {
	if e.Op != event.UsernsCreate {
		return nil
	}
	return &Finding{Message: fmt.Sprintf("%s (uid %d) created a user namespace through %s, in which it has all capabilities", e.Comm, e.UID, e.Syscall),
		Key: fmt.Sprint(e.PID)}
}
