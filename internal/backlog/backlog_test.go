package backlog

import (
	"testing"
	"time"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never happened: " + what)
		}
	}
}

func TestQueue(t *testing.T) {
	const limit = 3 * keep
	in := make(chan int)
	q := New(in, limit)
	n := 0
	send := func(k int) {
		for range k {
			in <- n
			n++
		}
	}
	want := 0
	read := func(k int) {
		t.Helper()
		for range k {
			if v := <-q.Out(); v != want {
				t.Fatalf("got %d, want %d", v, want)
			}
			want++
		}
	}

	send(limit) // does not wait, although nobody reads
	waitFor(t, "full", func() bool { return q.Len() == limit })
	select {
	case in <- -1:
		t.Fatal("took more than the limit")
	case <-time.After(20 * time.Millisecond):
	}

	// In order, also when room is made at the front, and when it was empty.
	for range 10 {
		read(limit - 100)
		send(limit - 200)
		read(100)
		send(200)
	}
	read(n - want)
	waitFor(t, "empty", func() bool { return q.Len() == 0 })

	// What waits is still delivered after the end.
	send(10)
	close(in)
	read(10)
	if _, ok := <-q.Out(); ok {
		t.Fatal("not closed")
	}
}
