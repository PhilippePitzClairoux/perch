package store

import (
	"database/sql"
	"errors"
	"sync"
	"time"
)

const (
	// maxBatch is how many records may wait before saving starts early.
	maxBatch = 500
	// maxPending bounds the records kept in memory while the database is busy or
	// saving them fails. It is roughly 1 KiB each.
	maxPending = 32768
	// retryAfter is the pause after a failure, such as a full disk.
	retryAfter = time.Second
)

var errBacklog = errors.New("store: records dropped, because saving them keeps failing")

// queue holds the records that are not saved yet. It has a lock of its own, so
// that adding one does not wait for the database, which can be busy for more
// than a second when it deletes old records. Lock Log.mu first if both are needed.
type queue struct {
	mu      sync.Mutex
	pending []Event
	waiting bool      // a timer will save them
	saving  bool      // a goroutine is about to, without waiting for the timer
	retryAt time.Time // no more tries before this, after a failure
	failed  error     // from the background, for the next Append to return
	closed  bool
	autoSeq uint64 // next seq for callers that pass Seq==0 (e.g. attest)
}

// Flush saves the records that Append holds back.
func (l *Log) Flush() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.flushLocked()
}

// add queues a record, and sees to it that the queue is saved. It waits for that
// if the record is urgent, or if the queue is full: a slow database then slows
// the caller down, but loses nothing.
func (l *Log) add(e Event) error {
	q := &l.queue
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return nil
	}
	if e.Seq == 0 {
		e.Seq = q.autoSeq + 1
	}
	q.autoSeq = max(q.autoSeq, e.Seq)
	err := q.failed // of a save that nobody was told about
	q.failed = nil
	retry := !time.Now().Before(q.retryAt)
	if len(q.pending) >= maxPending && !retry {
		clear(q.pending)
		q.pending = q.pending[:0]
		err = errBacklog
	}
	q.pending = append(q.pending, e)
	n := len(q.pending)
	wait := retry && (l.cfg.BatchDelay <= 0 || e.Now || n >= maxPending)
	switch {
	case wait:
	case retry && n >= maxBatch:
		l.flushSoon()
	default:
		l.flushLater(l.cfg.BatchDelay)
	}
	q.mu.Unlock()
	if wait {
		return errors.Join(err, l.Flush())
	}
	return err
}

// flushSoon saves the queue in the background. The caller holds queue.mu.
func (l *Log) flushSoon() {
	if l.queue.saving {
		return
	}
	l.queue.saving = true
	go l.flushBackground(&l.queue.saving)
}

// flushLater makes sure that the queue is saved after a while. The caller holds
// queue.mu.
func (l *Log) flushLater(d time.Duration) {
	if l.queue.waiting {
		return
	}
	l.queue.waiting = true
	time.AfterFunc(max(d, time.Until(l.queue.retryAt)), func() { l.flushBackground(&l.queue.waiting) })
}

// flushBackground saves the queue and keeps an error for the next Append. It
// clears flag only once it has the database, so that no more than one of each
// kind wait for it.
func (l *Log) flushBackground(flag *bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queue.mu.Lock()
	*flag = false
	l.queue.mu.Unlock()
	if err := l.flushLocked(); err != nil {
		l.queue.mu.Lock()
		l.queue.failed = err
		l.queue.mu.Unlock()
	}
}

// flushLocked saves the queue in one transaction, then runs retention
// occasionally. If that fails, the queue is kept for another try. The caller
// holds l.mu, but not queue.mu.
func (l *Log) flushLocked() error {
	q := &l.queue
	if l.db == nil {
		return nil
	}
	q.mu.Lock()
	evs := q.pending
	q.pending = nil
	q.mu.Unlock()
	if len(evs) == 0 {
		return nil
	}
	if err := l.insert(evs); err != nil {
		q.mu.Lock()
		q.pending = append(evs, q.pending...)
		q.retryAt = time.Now().Add(retryAfter)
		l.flushLater(0)
		q.mu.Unlock()
		return err
	}
	q.mu.Lock()
	q.retryAt = time.Time{}
	q.mu.Unlock()
	for _, e := range evs {
		l.counts[Group{e.Kind, e.Severity, e.Type}]++
	}
	l.sinceEvict += len(evs)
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
