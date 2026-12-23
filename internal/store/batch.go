package store

import (
	"database/sql"
	"errors"
	"time"
)

const (
	// maxBatch is how many records are saved together at most.
	maxBatch = 500
	// maxPending bounds the records kept in memory while saving them fails.
	maxPending = 10 * maxBatch
	// retryAfter is the pause after a failure, such as a full disk.
	retryAfter = time.Second
)

var errBacklog = errors.New("store: records dropped, because saving them keeps failing")

// Flush saves the records that Append holds back.
func (l *Log) Flush() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.flushLocked()
}

// addLocked queues a record, and saves the queue if it is time to.
func (l *Log) addLocked(e Event) error {
	err := l.failed // of a save that nobody was told about
	l.failed = nil
	if len(l.pending) >= maxPending {
		l.pending = l.pending[:0]
		err = errBacklog
	}
	l.pending = append(l.pending, e)
	if now := l.cfg.BatchDelay <= 0 || e.Now || len(l.pending) >= maxBatch; now && !time.Now().Before(l.retryAt) {
		return errors.Join(err, l.flushLocked())
	}
	l.flushLater(l.cfg.BatchDelay)
	return err
}

// flushLater makes sure that the queue is saved after a while.
func (l *Log) flushLater(d time.Duration) {
	if l.waiting {
		return
	}
	l.waiting = true
	time.AfterFunc(max(d, time.Until(l.retryAt)), func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.waiting = false
		if err := l.flushLocked(); err != nil {
			l.failed = err
		}
	})
}

// flushLocked saves the queue in one transaction, then runs retention
// occasionally. If that fails, the queue is kept for another try.
func (l *Log) flushLocked() error {
	if l.db == nil || len(l.pending) == 0 {
		return nil
	}
	if err := l.insert(l.pending); err != nil {
		l.retryAt = time.Now().Add(retryAfter)
		l.flushLater(0)
		return err
	}
	for _, e := range l.pending {
		l.counts[Group{e.Kind, e.Severity, e.Type}]++
	}
	l.sinceEvict += len(l.pending)
	clear(l.pending) // let go of the payloads
	l.pending = l.pending[:0]
	l.retryAt = time.Time{}
	if l.sinceEvict >= evictEvery || time.Since(l.lastEvict) > evictInterval {
		l.evictLocked()
	}
	return nil
}

func (l *Log) insert(evs []Event) error {
	if len(evs) == 1 {
		return insertOne(l.ins, evs[0]) // a transaction of its own
	}
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins := tx.Stmt(l.ins)
	defer ins.Close()
	for _, e := range evs {
		if err := insertOne(ins, e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func insertOne(ins *sql.Stmt, e Event) error {
	_, err := ins.Exec(int64(e.Seq), e.Time.UnixNano(), e.Kind, e.Type, e.Severity,
		int64(e.PID), int64(e.PPID), int64(e.UID), e.Comm, e.Summary, e.MITRE, b2i(e.Excluded), e.Raw, e.Container)
	return err
}
