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
