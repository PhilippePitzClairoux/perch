// Package backlog holds what comes faster than it can be handled, as after a
// boot or when the computer wakes up.
package backlog

import "sync/atomic"

// keep is the room, in items, that a queue does not give back when it is empty.
const keep = 4096

// ready is how many items lie ready for the reader. Handing them over one by one
// would cost a switch between goroutines for each.
const ready = 1024

// Queue passes items on in their order, and takes new ones without waiting for
// the reader. Its memory grows with the items that wait, up to a limit.
type Queue[T any] struct {
	out     chan T
	waiting atomic.Int64
	limit   int // without those in out
}

// New returns a queue of what comes from in. When limit items (more than 1024) wait, no more are
// taken from in until the reader catches up. Out is closed after in is closed
// and everything was read.
func New[T any](in <-chan T, limit int) *Queue[T] {
	q := &Queue[T]{out: make(chan T, ready), limit: limit - ready}
	go q.run(in)
	return q
}

// Out is where to read the items.
func (q *Queue[T]) Out() <-chan T { return q.out }

// Len returns how many items wait.
func (q *Queue[T]) Len() int { return int(q.waiting.Load()) + len(q.out) }

// Limit returns how many items can wait.
func (q *Queue[T]) Limit() int { return q.limit + cap(q.out) }

func (q *Queue[T]) run(in <-chan T) {
	defer close(q.out)
	var items []T // waiting from first on
	first := 0
	for in != nil || first < len(items) {
		from := in
		if len(items)-first >= q.limit {
			from = nil
		}
		var to chan T // nil, so never ready, if nothing waits
		var next T
		if first < len(items) {
			to, next = q.out, items[first]
		}
		select {
		case v, ok := <-from:
			if !ok {
				in = nil
				continue
			}
			if len(items) == cap(items) && first > len(items)/2 {
				// Make room at the front instead of growing.
				n := copy(items, items[first:])
				clear(items[n:])
				items, first = items[:n], 0
			}
			items = append(items, v)
		case to <- next:
			var zero T
			items[first] = zero // for the garbage collector
			if first++; first == len(items) {
				items, first = items[:0], 0
				if cap(items) > keep {
					items = nil
				}
			}
		}
		q.waiting.Store(int64(len(items) - first))
	}
}
