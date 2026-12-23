package container

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perch/perch/internal/event"
)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what)
		}
	}
}

func TestUserEngine(t *testing.T) {
	hang := make(chan struct{})
	u := &userEngines{ask: func(uid uint32, id string) (string, string, error) {
		<-hang
		if uid != 1000 {
			return "", "", errors.New("no")
		}
		return "web\n", "nginx:1" + strings.Repeat("x", 500), nil
	}}
	mine := event.Containment{ID: idA, Owner: 1000}
	if c := u.describe(mine); c.Name != "" || c.Image != "" { // and does not wait
		t.Errorf("before the answer: %+v", c)
	}
	close(hang)
	eventually(t, "no answer", func() bool { return u.describe(mine).Name != "" })
	if c := u.describe(mine); c.Name != "web" || len(c.Image) != maxUserText || c.Verified {
		t.Errorf("got %q %q", c.Name, c.Image)
	}
	// The same ID of another user is another container.
	if c := u.describe(event.Containment{ID: idA, Owner: 1001}); c.Name != "" {
		t.Errorf("borrowed the name %q", c.Name)
	}
}

func TestOwner(t *testing.T) {
	r, _ := newTest(t)
	r.mount = t.TempDir()
	r.users.ask = func(uint32, string) (string, string, error) { return "mine", "app:1", nil }
	path := "/user.slice/user-1000.slice/user@1000.service/user.slice/docker-" + idB + ".scope"
	if err := os.MkdirAll(r.mount+path, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		if err := os.Chown(r.mount+path, 1000, 1000); err != nil {
			t.Fatal(err)
		}
	}
	c := r.fromCgroupPath(path)
	if c == nil || c.Verified || c.Owner == 0 {
		t.Fatalf("got %+v", c)
	}
	r.byCgroup[9] = c // cached before the engine answered
	eventually(t, "the image never came", func() bool {
		c, _ := r.fromCgroupID(9, 1)
		return c.Image == "app:1" && !c.Verified
	})
}

func TestPeer(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"Name":"/web","Config":{"Image":"nginx:1"}}`))
	}))
	if n, _, err := inspectAs(sock, idA, os.Getuid(), userTimeout); n != "web" || err != nil {
		t.Errorf("own engine: %q, %v", n, err)
	}
	if n, _, err := inspectAs(sock, idA, os.Getuid()+1, userTimeout); err == nil {
		t.Errorf("believed the engine of someone else: %q", n)
	}
}

func TestWholeMount(t *testing.T) {
	const info = "21 1 0:20 / / rw - overlay overlay rw\n22 21 0:20 /srv/box /mnt rw - overlay overlay rw\n"
	if !wholeMount(info, 21) || wholeMount(info, 22) || wholeMount(info, 2) {
		t.Error("top of a file system misjudged")
	}
}

// Short-lived processes are often gone before perch looks at them.
func TestRootOfExited(t *testing.T) {
	r, tbl := newTest(t)
	c := &event.Containment{ID: idA, Owner: 1000}
	self := uint32(os.Getpid())
	const gone = 0xfffffff
	tbl.Observe(&event.Fork{Header: event.Header{PID: self, PPID: 1, Container: c}})
	tbl.Observe(&event.Fork{Header: event.Header{PID: gone, PPID: self, Container: c}})
	f, err := r.Root(c, gone)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	other := &event.Containment{ID: idA, Owner: 1001}
	if f, err := r.Root(other, gone); err == nil {
		f.Close()
		t.Error("used the files of another user's container")
	}
}

func TestExitedStaysInside(t *testing.T) {
	r, tbl := newTest(t)
	const shim, gone, stray = 0xffffff0, 0xffffff1, 0xffffff2
	tbl.Observe(&event.Exec{Header: event.Header{PID: shim, PPID: 1, UID: 1000, Comm: "containerd-shim"},
		Filename: "/usr/bin/containerd-shim-runc-v2", Args: []string{"containerd-shim-runc-v2", "-id", idA}})
	tbl.Observe(&event.Fork{Header: event.Header{PID: gone, PPID: shim, Container: &event.Containment{ID: idA, Owner: 1000}}})
	tbl.Observe(&event.Fork{Header: event.Header{PID: stray, PPID: shim}})
	if c := r.fromTree(gone, true); c == nil || c.ID != idA {
		t.Errorf("a process that ended counts as the host's: %+v", c)
	}
	if c := r.fromTree(stray, true); c != nil {
		t.Errorf("the runtime counts as its container: %+v", c)
	}
}
