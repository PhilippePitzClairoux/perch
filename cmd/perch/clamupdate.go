package main

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/perch/perch/internal/clamav"
	"github.com/perch/perch/internal/integrity"
	"github.com/perch/perch/internal/probe"
)

// fileLock keeps other processes from changing perch's files. It is safe for
// concurrent use, and without an enforcer it does nothing.
type fileLock struct {
	enf    *probe.Enforcer
	mu     sync.Mutex
	inodes map[probe.Inode]bool
}

func newFileLock(enf *probe.Enforcer, files []string) *fileLock {
	l := &fileLock{enf: enf, inodes: map[probe.Inode]bool{}}
	for _, f := range files {
		l.add(f)
	}
	return l
}

func (l *fileLock) add(path string) {
	if l.enf == nil {
		return
	}
	if in, err := probe.InodeOf(path); err == nil {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.enf.Protect(in)
		l.inodes[in] = true
	}
}

func (l *fileLock) remove(in probe.Inode) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.inodes, in)
	l.enf.Unprotect(in)
}

// reseal locks every file again and returns how many were not.
func (l *fileLock) reseal() int {
	if l.enf == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for in := range l.inodes {
		if !l.enf.IsProtected(in) {
			n++
		}
		l.enf.Protect(in)
	}
	return n
}

// clamGuard keeps downloaded databases locked from their first byte on, and
// tells the integrity check that perch itself replaced the old ones.
type clamGuard struct {
	lock  *fileLock
	integ *integrity.Monitor
}

func (g *clamGuard) Created(path string) { g.lock.add(path) }

func (g *clamGuard) Discarded(path string) {
	if in, err := probe.InodeOf(path); err == nil && g.lock.enf != nil {
		g.lock.remove(in)
	}
}

func (g *clamGuard) Replace(tmp, dest string, rename func() error) error {
	old, oldErr := probe.InodeOf(dest)
	if err := g.integ.Replace(dest, rename); err != nil {
		return err
	}
	if oldErr == nil && g.lock.enf != nil {
		g.lock.remove(old) // its number can be given to another file
	}
	return nil
}

// clamUpdater looks for new ClamAV databases from time to time.
type clamUpdater struct {
	updater  clamav.Updater
	interval time.Duration
	stamp    string       // its modification time is that of the last check
	reload   func() error // starts to use what is on disk
}

// managedClamDir is the only place where perch replaces databases itself.
// Others belong to someone else, such as freshclam.
func managedClamDir(stateDir string, paths []string) (string, bool) {
	dir := filepath.Join(stateDir, "clamav")
	abs, err := filepath.Abs(dir)
	return dir, err == nil && slices.ContainsFunc(paths, func(p string) bool {
		a, err := filepath.Abs(p)
		return err == nil && a == abs
	})
}

// run checks until ctx is done. After a restart it does not check again
// before it is time, since the server blocks those who ask too often.
func (u *clamUpdater) run(ctx context.Context) {
	wait := time.Minute
	if fi, err := os.Stat(u.stamp); err == nil {
		if left := u.interval - time.Since(fi.ModTime()); left > wait && left <= u.interval {
			wait = left
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait + rand.N(wait/10+1)):
		}
		wait = max(u.interval, u.check(ctx))
	}
}

// check updates the databases that are there, and returns how long the server
// asks to be left alone.
func (u *clamUpdater) check(ctx context.Context) (wait time.Duration) {
	up := u.updater
	up.DBs = nil
	for _, name := range clamav.DefaultDBs {
		if _, err := os.Stat(filepath.Join(up.Dir, name)); err == nil {
			up.DBs = append(up.DBs, name)
		}
	}
	if len(up.DBs) == 0 {
		return 0 // the download is large, so the first one is up to the user
	}
	if err := os.WriteFile(u.stamp, nil, 0o644); err != nil {
		slog.Warn("ClamAV update", "err", err)
	}
	os.Chtimes(u.stamp, time.Time{}, time.Now())
	res, err := up.Run(ctx)
	if err != nil {
		slog.Warn("ClamAV update", "err", err)
		return 0
	}
	updated := false
	for _, r := range res {
		switch {
		case ctx.Err() != nil:
			return 0
		case r.Err != "":
			slog.Warn("ClamAV update failed; the signatures there are stay in use", "database", r.Name, "err", r.Err)
		case r.Updated:
			slog.Info("ClamAV signatures updated", "database", r.Name, "from", r.OldVersion, "to", r.Version)
			updated = true
		}
		wait = max(wait, r.Wait)
	}
	if updated {
		if err := u.reload(); err != nil {
			slog.Warn("loading the new ClamAV signatures failed; the previous ones stay in use", "err", err)
		}
		debug.FreeOSMemory() // both sets were in memory for a moment
	}
	return wait
}
