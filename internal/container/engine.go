package container

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

// engines asks Docker and Podman about containers.
type engines struct {
	sockets []string
	pause   time.Time // after a timeout, so a hung engine cannot stall events
}

// Only root's sockets: a user's own engine could claim any name.
func newEngines() *engines {
	return &engines{sockets: []string{"/run/docker.sock", "/var/run/docker.sock", "/run/podman/podman.sock"}}
}

const engineTimeout = 300 * time.Millisecond

var errNoEngine = errors.New("no container engine knows it")

// lookup asks root's engines. It is not safe for concurrent use.
func (e *engines) lookup(id string) (name, image string, err error) {
	if time.Now().Before(e.pause) {
		return "", "", errNoEngine
	}
	for _, sock := range e.sockets {
		st, err := os.Stat(sock)
		if err != nil || st.Mode()&os.ModeSocket == 0 {
			continue
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != 0 {
			continue
		}
		name, image, err := inspect(sock, id)
		if err == nil {
			return name, image, nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			e.pause = time.Now().Add(10 * time.Second)
			return "", "", err
		}
	}
	return "", "", errNoEngine
}

func inspect(sock, id string) (name, image string, err error) {
	return inspectAs(sock, id, -1, engineTimeout)
}

// inspectAs refuses an engine that is not run by uid, unless uid is negative.
func inspectAs(sock, id string, uid int, timeout time.Duration) (name, image string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cl := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
			if err == nil && uid >= 0 && peerUID(c) != uid {
				c.Close()
				return nil, errNoEngine
			}
			return c, err
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine/containers/"+id+"/json", nil)
	if err != nil {
		return "", "", err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", errNoEngine
	}
	var d struct {
		Name   string
		Config struct{ Image string }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&d); err != nil {
		return "", "", err
	}
	name = strings.TrimPrefix(d.Name, "/")
	if name == "" {
		return "", "", errNoEngine
	}
	return name, d.Config.Image, nil
}
