package detect

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/perch/perch/internal/event"
)

// renamedUtilityRule: a copy of a shell, interpreter or network tool that runs
// under another name. The image is compared with the installed tools, so any
// name is noticed.
type renamedUtilityRule struct {
	bySize map[int64][]string // installed tools
	read   time.Time
	// image opens what a process runs (replaced in tests).
	image func(pid uint32) (*os.File, error)
}

func (*renamedUtilityRule) Meta() Meta {
	return Meta{ID: "RENAMED_UTILITY", Name: "Copy of a system tool running under another name", Severity: SevHigh,
		MITRE: []string{"T1036.003"}}
}

// copiedTools are the tools worth hiding, besides shells, interpreters and
// netTools.
var copiedTools = set("curl", "wget", "ssh", "scp", "sftp", "openssl", "rclone", "tcpdump", "nmap", "gdb", "strace",
	"docker", "kubectl", "nsenter", "unshare", "chattr", "systemctl", "tor", "gcc", "xxd", "tar", "zip", "7z", "gpg")

func isTool(name string) bool {
	n := imageName(name)
	return shells[n] || isInterpreter(name) || netTools[n] || copiedTools[name]
}

// systemImage reports whether path is where installed programs lie.
func systemImage(path string) bool {
	for _, d := range []string{"/usr/", "/bin/", "/sbin/", "/lib", "/opt/", "/nix/", "/snap/", "/gnu/", "/var/lib/"} {
		if strings.HasPrefix(path, d) && !strings.HasPrefix(path, "/usr/local/") {
			return true
		}
	}
	return false
}

func (r *renamedUtilityRule) index(now time.Time) {
	if r.bySize != nil && now.Sub(r.read) < 10*time.Minute {
		return
	}
	r.bySize, r.read = map[int64][]string{}, now
	seen := map[string]bool{}
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if !isTool(e.Name()) {
				continue
			}
			p, err := filepath.EvalSymlinks(filepath.Join(dir, e.Name()))
			if err != nil || seen[p] {
				continue
			}
			seen[p] = true
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
				r.bySize[st.Size()] = append(r.bySize[st.Size()], p)
			}
		}
	}
}

func (r *renamedUtilityRule) OnExec(c *Ctx, e *event.Exec) *Finding {
	if systemImage(e.Filename) || e.Container != nil && e.Container.Verified {
		return nil // containers bring their own tools
	}
	open := r.image
	if open == nil {
		open = func(pid uint32) (*os.File, error) {
			return os.Open("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
		}
	}
	f, err := open(e.PID)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil
	}
	r.index(e.Time)
	name := filepath.Base(e.Filename)
	for _, tool := range r.bySize[st.Size()] {
		real := filepath.Base(tool)
		if name == real || imageName(name) == imageName(real) {
			continue
		}
		t, err := os.Open(tool)
		if err != nil {
			continue
		}
		ts, err := t.Stat()
		// The tool itself reached by a link in another folder, as in Python
		// virtual environments, is not a copy.
		same := err == nil && !os.SameFile(st, ts) && sameContent(f, t, st.Size())
		t.Close()
		if same {
			return &Finding{Message: fmt.Sprintf("%s is a copy of %s", e.Filename, tool), Key: e.Filename,
				Details: map[string]any{"original": tool}}
		}
	}
	return nil
}

func sameContent(a, b *os.File, size int64) bool {
	ra, rb := io.NewSectionReader(a, 0, size), io.NewSectionReader(b, 0, size)
	ba, bb := make([]byte, 64<<10), make([]byte, 64<<10)
	for {
		na, ea := io.ReadFull(ra, ba)
		nb, eb := io.ReadFull(rb, bb)
		if na != nb || !bytes.Equal(ba[:na], bb[:nb]) {
			return false
		}
		if ea != nil || eb != nil {
			return ea == eb
		}
	}
}

func inTmp(path string) bool {
	for _, d := range tmpDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}
