package clamav

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultMirror is the official ClamAV signature CDN used by freshclam.
const DefaultMirror = "https://database.clamav.net"

// DefaultDBs are the standard databases worth fetching for whole-file hash
// signatures. bytecode.cvd carries no hash signatures and is omitted.
var DefaultDBs = []string{"main.cvd", "daily.cvd"}

// DefaultUserAgent identifies the downloader. The ClamAV CDN rejects requests
// with an unrecognised User-Agent (HTTP 403), so this mimics freshclam's
// family; override it with Updater.UserAgent if a mirror needs something else.
const DefaultUserAgent = "ClamAV/1.4.1 (perch)"

// Updater downloads ClamAV CVD databases into a local directory, skipping any
// that the mirror reports unchanged since the local copy.
type Updater struct {
	Mirror    string       // base URL (default DefaultMirror)
	Dir       string       // destination directory
	DBs       []string     // file names to fetch (default DefaultDBs)
	UserAgent string       // HTTP User-Agent (default DefaultUserAgent)
	Client    *http.Client // HTTP client (default: 10-minute timeout)
	// SkipVerify disables cryptographic verification of a downloaded CVD (body
	// MD5 + RSA signature against ClamAV's public key). Verification is on by
	// default; a failed check rejects the download rather than installing it.
	SkipVerify bool
}

// UpdateResult reports the outcome for one database file.
type UpdateResult struct {
	Name       string `json:"name"`
	Updated    bool   `json:"updated"`              // a newer copy was downloaded
	Unchanged  bool   `json:"unchanged"`            // mirror reported not modified
	Bytes      int64  `json:"bytes,omitempty"`      // bytes written when updated
	Version    int    `json:"version,omitempty"`    // CVD version now on disk
	OldVersion int    `json:"oldVersion,omitempty"` // CVD version previously on disk
	Verified   bool   `json:"verified,omitempty"`   // body MD5 + RSA signature checked
	Err        string `json:"error,omitempty"`
}

func (u *Updater) mirror() string {
	if u.Mirror != "" {
		return strings.TrimRight(u.Mirror, "/")
	}
	return DefaultMirror
}

func (u *Updater) dbs() []string {
	if len(u.DBs) > 0 {
		return u.DBs
	}
	return DefaultDBs
}

func (u *Updater) ua() string {
	if u.UserAgent != "" {
		return u.UserAgent
	}
	return DefaultUserAgent
}

func (u *Updater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

// Run downloads every configured database, returning one result per file. It
// returns an error only for a setup failure (e.g. the directory cannot be
// created); per-file problems are reported in the results' Err field so one
// bad mirror entry does not abort the rest.
func (u *Updater) Run(ctx context.Context) ([]UpdateResult, error) {
	if u.Dir == "" {
		return nil, fmt.Errorf("clamav: update directory not set")
	}
	if err := os.MkdirAll(u.Dir, 0o755); err != nil {
		return nil, err
	}
	var out []UpdateResult
	for _, name := range u.dbs() {
		out = append(out, u.one(ctx, name))
	}
	return out, nil
}

func (u *Updater) one(ctx context.Context, name string) UpdateResult {
	res := UpdateResult{Name: name}
	dest := filepath.Join(u.Dir, filepath.Base(name))
	// Local version and mtime, used to avoid re-downloading an unchanged DB.
	var modTime time.Time
	if fi, err := os.Stat(dest); err == nil {
		modTime = fi.ModTime()
		if v, err := ReadCVDVersion(dest); err == nil {
			res.OldVersion, res.Version = v, v
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.mirror()+"/"+name, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	req.Header.Set("User-Agent", u.ua())
	if !modTime.IsZero() {
		req.Header.Set("If-Modified-Since", modTime.UTC().Format(http.TimeFormat))
	}
	resp, err := u.client().Do(req)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		res.Unchanged = true
		return res
	case http.StatusOK:
		// proceed
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		res.Err = fmt.Sprintf("GET %s: %s: %s", name, resp.Status, strings.TrimSpace(string(body)))
		return res
	}

	// Stream to a temp file in the destination dir, then validate and rename.
	tmp, err := os.CreateTemp(u.Dir, "."+filepath.Base(name)+".*")
	if err != nil {
		res.Err = err.Error()
		return res
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	n, err := io.Copy(tmp, resp.Body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		res.Err = err.Error()
		return res
	}
	v, err := ReadCVDVersion(tmpName)
	if err != nil {
		res.Err = fmt.Sprintf("downloaded %s is not a CVD/CLD: %v", name, err)
		return res
	}
	// Authenticate the download before installing it: a poisoned mirror or a
	// TLS-stripping attacker must not be able to swap in a forged database.
	if !u.SkipVerify {
		if err := VerifyCVD(tmpName); err != nil {
			res.Err = fmt.Sprintf("verification of %s failed: %v", name, err)
			return res
		}
		res.Verified = true
	}
	if err := os.Rename(tmpName, dest); err != nil {
		res.Err = err.Error()
		return res
	}
	res.Updated, res.Bytes, res.Version = true, n, v
	return res
}

// ReadCVDVersion reads the version field from a .cvd/.cld 512-byte header. The
// header is colon-separated: "ClamAV-VDB:<buildtime>:<version>:<sigs>:…".
func ReadCVDVersion(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	hdr := make([]byte, 512)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return 0, err
	}
	if !strings.HasPrefix(string(hdr), "ClamAV-VDB:") {
		return 0, fmt.Errorf("not a CVD/CLD header")
	}
	parts := strings.SplitN(string(hdr), ":", 4)
	if len(parts) < 3 {
		return 0, fmt.Errorf("malformed CVD header")
	}
	v, err := strconv.Atoi(strings.TrimSpace(parts[2]))
	if err != nil {
		return 0, fmt.Errorf("malformed CVD version: %w", err)
	}
	return v, nil
}
