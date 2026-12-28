package probe

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// After sleep, the monotonic clock of Go lags behind the kernel's timestamps. So
// event times must be compared by the wall clock.
func TestEventTimeWithoutMonotonicClock(t *testing.T) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Skip(err)
	}
	h := header(newClock().boot, &perchEventHdr{TsNs: uint64(ts.Nano())})
	if h.Time != h.Time.Round(0) {
		t.Error("has a monotonic reading")
	}
	if d := time.Since(h.Time).Abs(); d > time.Second {
		t.Errorf("off by %s", d)
	}
}

func TestClockFollowsWallClock(t *testing.T) {
	right := BootTime()
	c := clock{boot: right.Add(-time.Hour), checked: time.Now()}
	c.adjust()
	if right.Sub(c.boot) < time.Minute {
		t.Error("looked again too soon")
	}
	c.checked = time.Now().Add(-2 * time.Second)
	c.adjust()
	if d := c.boot.Sub(right).Abs(); d > time.Second {
		t.Errorf("still off by %s", d)
	}
	// Small differences stay, for the order of events.
	near := c.boot.Add(maxClockError / 2)
	c = clock{boot: near, checked: time.Now().Add(-2 * time.Second)}
	if c.adjust(); !c.boot.Equal(near) {
		t.Error("corrected a small difference")
	}
}
