package deps

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// This file extracts the installed OS packages (and the distro release) from a
// *local* container image in pure Go, over the Docker/Podman socket API. It
// creates a container from the image without starting it, copies the package
// database and os-release file out via the archive endpoint, parses them with
// the same parsers used for the host, then deletes the container.

// errNoPackages marks an image that was readable but has no OS package database
// (a distroless or scratch image). It is informational, not a failure.
var errNoPackages = errors.New("no OS package database (distroless or scratch image)")

// imageContents is what we can learn about one image's software.
type imageContents struct {
	Ecosystem string    // OSV ecosystem, e.g. "Alpine:v3.10" or "Debian:13"
	Packages  []Package // installed OS packages
}

// extractClient dials a unix socket with a timeout generous enough for a
// create + copy + delete round-trip.
func extractClient(sock string) *http.Client {
	return &http.Client{
		Timeout: 45 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
	}
}

// extractImage tries each socket in turn; the first on which the image resolves
// wins. A socket that does not have the image (create → 404) is skipped.
func extractImage(ctx context.Context, sockets []string, ref string) (imageContents, error) {
	var lastErr error
	for _, sock := range sockets {
		ic, err := extractImageOn(ctx, sock, ref)
		if err == nil {
			return ic, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no container socket available")
	}
	return imageContents{}, lastErr
}

func extractImageOn(ctx context.Context, sock, ref string) (imageContents, error) {
	cli := extractClient(sock)
	id, err := containerCreate(ctx, cli, ref)
	if err != nil {
		return imageContents{}, err
	}
	defer containerDelete(context.WithoutCancel(ctx), cli, id)

	var ic imageContents
	// Distro release → OSV ecosystem.
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := containerCopyFile(ctx, cli, id, p); err == nil {
			ic.Ecosystem = ecosystemFromOSRelease(b)
			break
		}
	}
	// Package database, by distro family.
	if b, err := containerCopyFile(ctx, cli, id, "/var/lib/dpkg/status"); err == nil {
		ic.Packages = parseDpkg(bytes.NewReader(b))
	} else if b, err := containerCopyFile(ctx, cli, id, "/lib/apk/db/installed"); err == nil {
		ic.Packages = parseApk(bytes.NewReader(b))
	}
	if ic.Ecosystem == "" && len(ic.Packages) == 0 {
		return imageContents{}, errNoPackages
	}
	return ic, nil
}

func containerCreate(ctx context.Context, cli *http.Client, ref string) (string, error) {
	// Supply a dummy Cmd so images with no default command (distroless/hardened)
	// can still be *created* — Docker only requires a command to exist in the
	// config, not that it is runnable, and we never start the container.
	body, _ := json.Marshal(map[string]any{"Image": ref, "Cmd": []string{"/perch-noop"}})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://d/v1.41/containers/create", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("create container from %s: %s: %s", ref, resp.Status, strings.TrimSpace(string(msg)))
	}
	var out struct {
		Id string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.Id == "" {
		return "", fmt.Errorf("create container from %s: empty id", ref)
	}
	return out.Id, nil
}

func containerDelete(ctx context.Context, cli *http.Client, id string) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, "http://d/v1.41/containers/"+id+"?force=true&v=true", nil)
	if resp, err := cli.Do(req); err == nil {
		resp.Body.Close()
	}
}

// containerCopyFile returns the bytes of a single file inside the container,
// via the archive (docker cp) endpoint, which streams a tar.
func containerCopyFile(ctx context.Context, cli *http.Client, id, path string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://d/v1.41/containers/"+id+"/archive?path="+urlQueryEscape(path), nil)
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("copy %s: %s", path, resp.Status)
	}
	return firstTarFile(io.LimitReader(resp.Body, maxDBBytes))
}

// firstTarFile reads the first regular file from a tar stream.
func firstTarFile(r io.Reader) ([]byte, error) {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("empty archive")
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(tr, maxDBBytes))
		}
	}
}

// hostEcosystem derives the OSV ecosystem for the running host from its
// os-release file.
func hostEcosystem() string {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := os.ReadFile(p); err == nil {
			if eco := ecosystemFromOSRelease(b); eco != "" {
				return eco
			}
		}
	}
	return ""
}

// ecosystemFromOSRelease maps an os-release file to an OSV ecosystem string.
func ecosystemFromOSRelease(b []byte) string {
	id, versionID, versionCodename := "", "", ""
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "VERSION_ID":
			versionID = v
		case "VERSION_CODENAME":
			versionCodename = strings.ToLower(v)
		}
	}
	switch id {
	case "alpine":
		// OSV uses the major.minor branch, e.g. "Alpine:v3.10".
		parts := strings.Split(versionID, ".")
		if len(parts) >= 2 {
			return "Alpine:v" + parts[0] + "." + parts[1]
		}
		if versionID != "" {
			return "Alpine:v" + versionID
		}
	case "debian":
		if versionID != "" {
			return "Debian:" + versionID
		}
		if n := debianCodenameToMajor(versionCodename); n != "" {
			return "Debian:" + n
		}
	case "ubuntu":
		if versionID != "" {
			return "Ubuntu:" + versionID
		}
	}
	return ""
}

// debianCodenameToMajor maps recent Debian codenames to their release number,
// for images whose os-release omits VERSION_ID (testing/sid-derived bases).
func debianCodenameToMajor(code string) string {
	switch code {
	case "trixie":
		return "13"
	case "bookworm":
		return "12"
	case "bullseye":
		return "11"
	case "buster":
		return "10"
	}
	return ""
}

// urlQueryEscape escapes a path for the archive query without pulling net/url
// into this hot path's call sites (and to keep '/' readable in logs is not a
// concern since Docker expects it percent-encoded).
func urlQueryEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' || c == '/' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
