// Package users resolves uids to user names from /etc/passwd, caching the
// file until it changes.
package users

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	mu      sync.Mutex
	names   map[uint32]string
	modTime time.Time
	checked time.Time
	path    = "/etc/passwd"
)

// Name returns the user name for uid, or the uid in decimal if unknown.
func Name(uid uint32) string {
	mu.Lock()
	defer mu.Unlock()
	refresh()
	if n, ok := names[uid]; ok {
		return n
	}
	return strconv.FormatUint(uint64(uid), 10)
}

// refresh re-reads the passwd file at most every 5 seconds, and only when
// its modification time changed.
func refresh() {
	now := time.Now()
	if names != nil && now.Sub(checked) < 5*time.Second {
		return
	}
	checked = now
	st, err := os.Stat(path)
	if err != nil || (names != nil && st.ModTime().Equal(modTime)) {
		if names == nil {
			names = map[uint32]string{}
		}
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	m := map[uint32]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.SplitN(sc.Text(), ":", 4)
		if len(fs) < 3 {
			continue
		}
		if uid, err := strconv.ParseUint(fs[2], 10, 32); err == nil {
			if _, dup := m[uint32(uid)]; !dup {
				m[uint32(uid)] = fs[0]
			}
		}
	}
	names, modTime = m, st.ModTime()
}
