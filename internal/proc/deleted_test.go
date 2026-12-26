package proc

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestImageDeleted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	in, err := os.Open("/bin/sleep")
	if err != nil {
		t.Skip(err)
	}
	defer in.Close()
	out, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o755)
	io.Copy(out, in)
	out.Close()
	c := exec.Command(path, "20")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	defer c.Wait()
	defer c.Process.Kill()
	time.Sleep(50 * time.Millisecond)
	for _, want := range []bool{false, true} {
		if exe, gone := Image(uint32(c.Process.Pid)); exe != path || gone != want {
			t.Errorf("%q %v, want %v", exe, gone, want)
		}
		os.Remove(path)
	}
}
