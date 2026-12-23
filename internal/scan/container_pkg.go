package scan

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mattn/go-sqlite3"

	"github.com/perch/perch/internal/container"
)

// A container is a system of its own: its files come from its own packages,
// not from those of the host. This file reads the package database inside it.
// Whoever controls the container controls that database too, so its contents
// are parsed with limits, and never by the host's package manager.

const hostPackages = "host"

// packagesOf decides whose packages the file f should come from: those of the
// host, of a container (then it returns a key for it), or "" for nobody's.
func (s *Scanner) packagesOf(f *os.File, root *container.Root, r *Result) string {
	switch {
	case s.pkgs == nil || r.Deleted:
		return ""
	case r.Container == nil:
		return hostPackages
	case SystemPath(r.Path):
		// Being in a container, or pretending to be, is no way around the
		// check of a file of the host.
		if st, err := os.Stat(r.Path); err == nil {
			if own, err := f.Stat(); err == nil && os.SameFile(st, own) {
				return hostPackages
			}
		}
	}
	if root == nil {
		return ""
	}
	if container.IsHostRoot(root) {
		return hostPackages
	}
	// Files mounted into the container, such as Docker's own init, belong to
	// neither.
	mnt, ok := container.Mount(root.File)
	if m, ok2 := container.Mount(f); !ok || !ok2 || m != mnt {
		return ""
	}
	st, err := root.Stat()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s/%d/%d", r.Container.ID, st.Sys().(*syscall.Stat_t).Dev, mnt)
}

// checkPackage asks the packages that packagesOf returned.
func (s *Scanner) checkPackage(whose string, f *os.File, root *container.Root, r *Result) PkgResult {
	if whose == "" || r.Hashes == nil {
		return PkgResult{}
	}
	if whose == hostPackages {
		return s.pkgs.Check(r.Path, r.Hashes.MD5)
	}
	path := r.Path
	// The kernel knows the real path behind any symlinks. After a mere chroot
	// that starts outside of the new root.
	if p := pathOf(f); filepath.IsAbs(p) {
		path = p
		if dir := pathOf(root.File); dir != "/" {
			if in, ok := strings.CutPrefix(p, dir+"/"); ok {
				path = "/" + in
			}
		}
	}
	res := s.ctPkgs.check(whose, root, path, r.Hashes)
	if res.State == PkgUnpackaged {
		// Images are often built by copying programs in, so only what came
		// later counts. The ctime cannot be set, unlike the mtime.
		if t, ok := container.Created(root); !ok || r.Key.Ctime <= t.UnixNano() {
			return PkgResult{}
		}
	}
	res.InContainer = res.State != PkgUnknown
	return res
}

func pathOf(f *os.File) string {
	p, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	return p
}

const (
	maxContainerDBs = 32
	maxPkgDBSize    = 128 << 20 // bytes read per container
	maxPkgFiles     = 1 << 20
)

// containerPackages caches the package databases of containers.
type containerPackages struct {
	mu  sync.Mutex
	dbs map[string]*containerDB
}

type containerDB struct {
	used time.Time // guarded by containerPackages.mu

	mu    sync.Mutex
	stamp string // version of the database that files is from
	files *pkgFiles
	next  time.Time // do not read it again before
}

// pkgFiles is what a package database says about files.
type pkgFiles struct {
	sums     map[string]pkgSum // absolute path -> digest, of any kind, in md5
	diverted map[string]bool
	left     int64 // bytes that may still be read
}

func (c *containerPackages) check(key string, root *container.Root, path string, d *Digests) PkgResult {
	c.mu.Lock()
	db := c.dbs[key]
	if db == nil {
		if c.dbs == nil {
			c.dbs = map[string]*containerDB{}
		}
		if len(c.dbs) >= maxContainerDBs {
			oldest := ""
			for k, v := range c.dbs {
				if oldest == "" || v.used.Before(c.dbs[oldest].used) {
					oldest = k
				}
			}
			delete(c.dbs, oldest)
		}
		db = &containerDB{}
		c.dbs[key] = db
	}
	db.used = time.Now()
	c.mu.Unlock()

	db.mu.Lock()
	defer db.mu.Unlock()
	if db.files != nil {
		if r := db.files.verdict(path, d); r.State == PkgVerified {
			return r
		}
	}
	// Packages may have been installed since.
	stamp, read := findPkgDB(root)
	if read == nil {
		return PkgResult{}
	}
	if stamp != db.stamp {
		start := time.Now()
		if start.Before(db.next) {
			return PkgResult{} // a container must not keep perch busy with this
		}
		files := &pkgFiles{sums: map[string]pkgSum{}, left: maxPkgDBSize}
		err := read(files)
		db.next = time.Now().Add(10 * time.Since(start))
		db.files, db.stamp = files, stamp
		if err != nil {
			db.files = nil
		}
	}
	if db.files == nil {
		return PkgResult{}
	}
	return db.files.verdict(path, d)
}

func (p *pkgFiles) verdict(path string, d *Digests) PkgResult {
	if len(p.sums) == 0 || p.diverted[path] {
		return PkgResult{}
	}
	s, ok := p.sums[path]
	if !ok {
		if alt := usrMerged(path); alt != "" {
			s, ok = p.sums[alt]
		}
	}
	if !ok {
		if SystemPath(path) {
			return PkgResult{State: PkgUnpackaged}
		}
		return PkgResult{}
	}
	got := ""
	switch len(s.md5) {
	case len(d.MD5):
		got = d.MD5
	case len(d.SHA1):
		got = d.SHA1
	case len(d.SHA256):
		got = d.SHA256
	default:
		return PkgResult{}
	}
	if got == s.md5 {
		return PkgResult{State: PkgVerified, Package: s.pkg}
	}
	return PkgResult{State: PkgModified, Package: s.pkg}
}

var errPkgDB = errors.New("package database too large or damaged")

func (p *pkgFiles) add(path, pkg, sum string) error {
	if len(p.sums) >= maxPkgFiles {
		return errPkgDB
	}
	p.sums[path] = pkgSum{pkg: pkg, md5: sum}
	return nil
}

// read returns a file's contents, within what may still be read.
func (p *pkgFiles) read(f *os.File) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, p.left+1))
	p.left -= int64(len(b))
	if p.left < 0 {
		return nil, errPkgDB
	}
	return b, err
}

// findPkgDB looks for a package database below root. stamp changes with it.
// read is nil if there is none, or if it is being changed.
func findPkgDB(root *container.Root) (stamp string, read func(*pkgFiles) error) {
	version := func(path string, dir bool) string {
		f, err := container.OpenIn(root, path)
		if err != nil {
			return ""
		}
		defer f.Close()
		key, st, err := KeyOf(f)
		if err != nil || st.IsDir() != dir || !dir && !st.Mode().IsRegular() {
			return ""
		}
		return fmt.Sprint(path, key)
	}
	// The second is for "distroless" images.
	for _, dir := range []string{"/var/lib/dpkg/info", "/var/lib/dpkg/status.d"} {
		if v := version(dir, true); v != "" {
			return v, func(p *pkgFiles) error { return p.readDpkg(root, dir) }
		}
	}
	for _, path := range []string{"/lib/apk/db/installed", "/usr/lib/apk/db/installed"} {
		if v := version(path, false); v != "" {
			return v, func(p *pkgFiles) error { return p.readApk(root, path) }
		}
	}
	for _, path := range []string{"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/rpmdb.sqlite"} {
		if v := version(path, false); v != "" {
			if wal, err := container.OpenIn(root, path+"-wal"); err == nil {
				st, err := wal.Stat()
				wal.Close()
				if err != nil || st.Size() > 0 {
					return "", nil // rpm is at work, or stopped halfway
				}
			}
			return v, func(p *pkgFiles) error { return p.readRPM(root, path) }
		}
	}
	return "", nil
}

func (p *pkgFiles) readDpkg(root *container.Root, dir string) error {
	d, err := container.OpenIn(root, dir)
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(100_000)
	if err != nil && err != io.EOF {
		return err
	}
	for _, name := range names {
		pkg, ok := strings.CutSuffix(name, ".md5sums")
		if !ok {
			continue
		}
		pkg, _, _ = strings.Cut(pkg, ":") // libc6:amd64
		f, err := container.OpenIn(root, filepath.Join(dir, name))
		if err != nil {
			continue
		}
		var data []byte
		if st, serr := f.Stat(); serr == nil && st.Mode().IsRegular() {
			data, err = p.read(f)
		}
		f.Close()
		if err != nil {
			return err
		}
		for line := range bytes.SplitSeq(data, []byte{'\n'}) {
			sum, file, ok := bytes.Cut(line, []byte("  "))
			if !ok || len(sum) != 32 {
				continue
			}
			if err := p.add("/"+string(file), pkg, string(sum)); err != nil {
				return err
			}
		}
	}
	if f, err := container.OpenIn(root, "/var/lib/dpkg/diversions"); err == nil {
		defer f.Close()
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
			p.diverted = parseDiversions(io.LimitReader(f, 1<<20))
		}
	}
	return nil
}

// readApk reads Alpine's list of installed packages: P: names a package, F: a
// folder, R: a file in it and Z: its digest.
func (p *pkgFiles) readApk(root *container.Root, path string) error {
	f, err := container.OpenIn(root, path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := p.read(f)
	if err != nil {
		return err
	}
	pkg, dir, file := "", "", ""
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := string(line[2:])
		switch line[0] {
		case 'P':
			pkg, dir, file = v, "", ""
		case 'F':
			dir, file = v, ""
		case 'R':
			file = v
		case 'Z':
			// Q1 is SHA-1, Q2 SHA-256. Settings are meant to be changed.
			if len(v) < 2 || v[0] != 'Q' || file == "" || dir == "etc" || strings.HasPrefix(dir, "etc/") {
				continue
			}
			sum, err := base64.StdEncoding.DecodeString(v[2:])
			if err != nil {
				continue
			}
			if err := p.add(filepath.Join("/", dir, file), pkg, hex.EncodeToString(sum)); err != nil {
				return err
			}
		}
	}
	return nil
}

// readRPM reads the SQLite form of the RPM database, which Fedora and RHEL
// have used since 2020. The older formats are not supported.
func (p *pkgFiles) readRPM(root *container.Root, path string) error {
	f, err := container.OpenIn(root, path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := p.read(f)
	if err != nil {
		return err
	}
	if len(data) < 100 {
		return errPkgDB
	}
	data[18], data[19] = 1, 1  // no write-ahead log, which cannot be in memory
	p.left += int64(len(data)) // the packages in it are counted below

	// From memory, because SQLite would look a path up on the host.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.Raw(func(c any) error { return c.(*sqlite3.SQLiteConn).Deserialize(data, "main") }); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA trusted_schema = OFF; PRAGMA query_only = ON`); err != nil {
		return err
	}
	// A view could compute anything; the table is all rpm needs.
	var kind string
	if err := conn.QueryRowContext(ctx, `SELECT type FROM sqlite_master WHERE name = 'Packages'`).Scan(&kind); err != nil || kind != "table" {
		return cmp.Or(err, errPkgDB)
	}
	rows, err := conn.QueryContext(ctx, `SELECT blob FROM Packages WHERE length(blob) < 33554432`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var b sql.RawBytes
		if err := rows.Scan(&b); err != nil {
			return err
		}
		if p.left -= int64(len(b)); p.left < 0 {
			return errPkgDB
		}
		if err := p.addRPM(b); err != nil {
			return err
		}
	}
	return rows.Err()
}

// addRPM adds the files of one package from its RPM header: the number of
// entries, the size of the data, the entries (tag, type, offset, count) and
// the data.
func (p *pkgFiles) addRPM(b []byte) error {
	const (
		tagName, tagDigests, tagFlags       = 1000, 1035, 1037
		tagDirIndexes, tagBases, tagDirs    = 1116, 1117, 1118
		typeInt32, typeString, typeStrings  = 4, 6, 8
		flagConfig, flagGhost, entry, limit = 1, 64, 16, 1 << 20
	)
	be := binary.BigEndian
	if len(b) < 8 {
		return errPkgDB
	}
	n, size := uint64(be.Uint32(b)), uint64(be.Uint32(b[4:]))
	if n > limit || 8+n*entry+size > uint64(len(b)) {
		return errPkgDB
	}
	data := b[8+n*entry:][:size]
	ints := map[uint32][]uint32{}
	strs := map[uint32][]string{}
	for i := range n {
		e := b[8+i*entry:]
		tag, typ, off, count := be.Uint32(e), be.Uint32(e[4:]), uint64(be.Uint32(e[8:])), uint64(be.Uint32(e[12:]))
		switch tag {
		case tagName, tagDigests, tagFlags, tagDirIndexes, tagBases, tagDirs:
		default:
			continue
		}
		if off > size || count > limit {
			return errPkgDB
		}
		d := data[off:]
		switch typ {
		case typeInt32:
			if count*4 > uint64(len(d)) {
				return errPkgDB
			}
			for j := range count {
				ints[tag] = append(ints[tag], be.Uint32(d[j*4:]))
			}
		case typeString, typeStrings:
			for range count {
				s, rest, ok := bytes.Cut(d, []byte{0})
				if !ok {
					return errPkgDB
				}
				strs[tag] = append(strs[tag], string(s))
				d = rest
			}
		}
	}
	bases, dirs, digests := strs[tagBases], strs[tagDirs], strs[tagDigests]
	idx, flags := ints[tagDirIndexes], ints[tagFlags]
	if len(strs[tagName]) == 0 || len(idx) != len(bases) || len(digests) != len(bases) {
		return nil // a package without files, such as a key
	}
	for i, base := range bases {
		// Settings are meant to be changed, folders and links have no digest.
		if digests[i] == "" || i < len(flags) && flags[i]&(flagConfig|flagGhost) != 0 {
			continue
		}
		if int(idx[i]) >= len(dirs) {
			return errPkgDB
		}
		if err := p.add(dirs[idx[i]]+base, strs[tagName][0], digests[i]); err != nil {
			return err
		}
	}
	return nil
}

// parseDiversions returns the diverted-to and diverted-from paths, whose
// contents legitimately differ from the md5sums of their original package.
func parseDiversions(r io.Reader) map[string]bool {
	out := map[string]bool{}
	sc := bufio.NewScanner(r)
	for i := 0; sc.Scan(); i++ {
		if i%3 != 2 { // records are: from, to, package
			out[sc.Text()] = true
		}
	}
	return out
}
