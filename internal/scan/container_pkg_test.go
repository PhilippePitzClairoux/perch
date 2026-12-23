package scan

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/perch/perch/internal/container"
	"github.com/perch/perch/internal/event"
)

func digestsOf(s string) *Digests {
	m, s1, s2 := md5.Sum([]byte(s)), sha1.Sum([]byte(s)), sha256.Sum256([]byte(s))
	return &Digests{MD5: hex.EncodeToString(m[:]), SHA1: hex.EncodeToString(s1[:]), SHA256: hex.EncodeToString(s2[:])}
}

func put(t *testing.T, root, path, data string) {
	t.Helper()
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
		t.Fatal(err)
	}
}

func openDir(t *testing.T, path string) *container.Root {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return &container.Root{File: f}
}

// rpmHeader builds the header of a package with /usr/bin/tool and a setting.
func rpmHeader(digest string) []byte {
	var entries, data []byte
	be := binary.BigEndian
	add := func(tag, typ, count uint32, d []byte) {
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
		for _, v := range []uint32{tag, typ, uint32(len(data)), count} {
			entries = be.AppendUint32(entries, v)
		}
		data = append(data, d...)
	}
	add(1000, 6, 1, []byte("tools\x00"))
	add(1035, 8, 2, []byte(digest+"\x00"+digest+"\x00"))
	add(1037, 4, 2, []byte{0, 0, 0, 0, 0, 0, 0, 1})
	add(1116, 4, 2, []byte{0, 0, 0, 0, 0, 0, 0, 1})
	add(1117, 8, 2, []byte("tool\x00conf\x00"))
	add(1118, 8, 2, []byte("/usr/bin/\x00/usr/lib/\x00"))
	out := be.AppendUint32(nil, 6)
	out = be.AppendUint32(out, uint32(len(data)))
	return append(append(out, entries...), data...)
}

func TestContainerPackages(t *testing.T) {
	good := digestsOf("good")
	raw, _ := hex.DecodeString(good.SHA1)
	for name, setup := range map[string]func(root string){
		"dpkg":       func(r string) { put(t, r, "var/lib/dpkg/info/tools:amd64.md5sums", good.MD5+"  usr/bin/tool\n") },
		"distroless": func(r string) { put(t, r, "var/lib/dpkg/status.d/tools.md5sums", good.MD5+"  usr/bin/tool\n") },
		"apk": func(r string) {
			put(t, r, "lib/apk/db/installed", "P:tools\nF:usr/bin\nR:tool\na:0:0:755\nZ:Q1"+base64.StdEncoding.EncodeToString(raw)+"\n\n")
		},
		"rpm": func(r string) {
			put(t, r, "usr/lib/sysimage/rpm/rpmdb.sqlite", "")
			db, err := sql.Open("sqlite3", filepath.Join(r, "usr/lib/sysimage/rpm/rpmdb.sqlite")+"?_journal_mode=WAL")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(`CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)`); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO Packages VALUES (1, ?)`, rpmHeader(good.SHA256)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			root := openDir(t, dir)
			var c containerPackages
			if r := c.check("a", root, "/usr/bin/tool", good); r.State != PkgUnknown {
				t.Errorf("without packages: %+v", r)
			}
			setup(dir)
			for _, x := range []struct {
				path string
				d    *Digests
				want PkgResult
			}{
				{"/usr/bin/tool", good, PkgResult{State: PkgVerified, Package: "tools"}},
				{"/bin/tool", good, PkgResult{State: PkgVerified, Package: "tools"}},
				{"/usr/bin/tool", digestsOf("bad"), PkgResult{State: PkgModified, Package: "tools"}},
				{"/usr/bin/other", good, PkgResult{State: PkgUnpackaged}},
				{"/opt/other", good, PkgResult{}},
			} {
				if r := c.check("a", root, x.path, x.d); r != x.want {
					t.Errorf("%s: %+v, want %+v", x.path, r, x.want)
				}
			}
		})
	}
}

func TestContainerPackagesChange(t *testing.T) {
	dir := t.TempDir()
	root := openDir(t, dir)
	var c containerPackages
	put(t, dir, "var/lib/dpkg/info/a.md5sums", digestsOf("a").MD5+"  usr/bin/a\n")
	if r := c.check("k", root, "/usr/bin/b", digestsOf("b")); r.State != PkgUnpackaged {
		t.Fatalf("got %+v", r)
	}
	c.dbs["k"].next = time.Time{}
	put(t, dir, "var/lib/dpkg/info/b.md5sums", digestsOf("b").MD5+"  usr/bin/b\n")
	os.Chtimes(filepath.Join(dir, "var/lib/dpkg/info"), time.Time{}, time.Now().Add(time.Hour))
	if r := c.check("k", root, "/usr/bin/b", digestsOf("b")); r.State != PkgVerified {
		t.Errorf("a package installed since is not known: %+v", r)
	}
}

func TestDamagedPackages(t *testing.T) {
	h := rpmHeader("ab")
	for i := range h { // must not crash
		(&pkgFiles{sums: map[string]pkgSum{}}).addRPM(h[:i])
		b := append([]byte(nil), h...)
		b[i] = 0xff
		(&pkgFiles{sums: map[string]pkgSum{}}).addRPM(b)
	}
	dir := t.TempDir()
	// Links lead nowhere outside the container.
	put(t, dir, "secret/a.md5sums", digestsOf("a").MD5+"  usr/bin/a\n")
	put(t, dir, "root/usr/lib/sysimage/rpm/rpmdb.sqlite", string(make([]byte, 4096)))
	os.MkdirAll(filepath.Join(dir, "root/var/lib/dpkg"), 0o755)
	os.Symlink(filepath.Join(dir, "secret"), filepath.Join(dir, "root/var/lib/dpkg/info"))
	var c containerPackages
	if r := c.check("a", openDir(t, filepath.Join(dir, "root")), "/usr/bin/a", digestsOf("x")); r.State != PkgUnknown {
		t.Errorf("got %+v", r)
	}
	if err := (&pkgFiles{sums: map[string]pkgSum{}, left: 10}).readRPM(openDir(t, filepath.Join(dir, "root")), "/usr/lib/sysimage/rpm/rpmdb.sqlite"); err == nil {
		t.Error("size limit ignored")
	}
}

// A process that only claims to be in a container is still held to the host.
func TestPackagesOfHostFile(t *testing.T) {
	const path = "/usr/bin/env"
	f, err := os.Open(path)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	s := New(Config{Packages: true})
	fake := &event.Containment{ID: "x", Owner: 1000}
	if got := s.packagesOf(f, nil, &Result{Path: path, Container: fake}); got != hostPackages {
		t.Errorf("host file: %q", got)
	}
	other := openDir(t, t.TempDir())
	if got := s.packagesOf(other.File, openDir(t, "/"), &Result{Path: path, Container: fake}); got != hostPackages {
		t.Errorf("on the host's root: %q", got)
	}
	if got := s.packagesOf(other.File, nil, &Result{Path: path, Container: fake}); got != "" {
		t.Errorf("unknown root: %q", got)
	}
	if _, ok := container.Created(openDir(t, "/proc")); ok {
		t.Error("creation time of a container on procfs")
	}
}

func TestFindingsPerContainer(t *testing.T) {
	key := func(id string) string {
		out := Findings(Result{Path: "/usr/bin/x", Hashes: digestsOf("x"), Pkg: PkgResult{State: PkgModified, InContainer: true},
			Container: &event.Containment{ID: id}})
		if len(out) != 1 {
			t.Fatalf("got %+v", out)
		}
		return out[0].Finding.Key
	}
	if key("a") == key("b") {
		t.Error("an alert in one container silences the same in another")
	}
}
