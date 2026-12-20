// Package scan inspects executable images and other files: hashes for
// threat-intel lookups, YARA rules, package-manager integrity, packer and
// kernel-module signature checks.
package scan

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"syscall"
)

// Digests of a file's contents.
type Digests struct {
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

// FileKey identifies a file version: same key, same contents (barring
// writes that preserve mtime, which an attacker with that ability could
// use to evade any cache).
type FileKey struct {
	Dev, Ino uint64
	Size     int64
	Mtime    int64
	Ctime    int64
}

// KeyOf returns f's identity.
func KeyOf(f *os.File) (FileKey, os.FileInfo, error) {
	st, err := f.Stat()
	if err != nil {
		return FileKey{}, nil, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return FileKey{Size: st.Size(), Mtime: st.ModTime().UnixNano()}, st, nil
	}
	return FileKey{
		Dev: sys.Dev, Ino: sys.Ino, Size: sys.Size,
		Mtime: sys.Mtim.Nano(), Ctime: sys.Ctim.Nano(),
	}, st, nil
}

// HashReader computes all digests in one pass.
func HashReader(r io.Reader) (Digests, error) {
	m, s1, s256 := md5.New(), sha1.New(), sha256.New()
	if _, err := io.Copy(io.MultiWriter(m, s1, s256), r); err != nil {
		return Digests{}, err
	}
	return Digests{
		MD5: hex.EncodeToString(m.Sum(nil)), SHA1: hex.EncodeToString(s1.Sum(nil)),
		SHA256: hex.EncodeToString(s256.Sum(nil)),
	}, nil
}
