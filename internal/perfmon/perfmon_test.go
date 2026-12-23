package perfmon

import (
	"testing"
	"time"
)

func TestSample(t *testing.T) {
	drops := uint64(3)
	m := New(Config{Drops: func() uint64 { return drops }, Queue: func() (int, int) { return 2, 10 }})
	now := time.Now()
	m.sample(now)
	if len(m.last.History) != 0 {
		t.Fatal("a rate from a single measurement")
	}
	for range 50 {
		m.Event()
	}
	drops = 7
	m.sample(now.Add(5 * time.Second))
	r := m.last
	if len(r.History) != 1 || r.History[0].Events != 10 || r.History[0].Drops != 4 {
		t.Errorf("history = %+v, want 10 events/s and 4 drops", r.History)
	}
	if r.Events != 50 || r.Drops != 7 || r.Queue.Used != 2 || r.Queue.Size != 10 || r.Ring != nil {
		t.Errorf("report = %+v", r)
	}
	if r.Process.RSS == 0 || r.Process.Threads == 0 || r.Process.Goroutines == 0 || r.Process.Files == 0 || r.Memory == 0 {
		t.Errorf("process = %+v", r.Process)
	}
	if r.History[0].BPF != nil || m.timing != nil {
		t.Error("the programs are timed though nobody looks")
	}
	for i := range maxHistory + 5 {
		m.sample(now.Add(time.Duration(i+2) * 5 * time.Second))
	}
	if n := len(m.last.History); n != maxHistory {
		t.Errorf("%d points kept, want %d", n, maxHistory)
	}
}

func TestStop(t *testing.T) {
	closed := false
	m := New(Config{Drops: func() uint64 {
		if closed {
			t.Error("read after Stop")
		}
		return 0
	}})
	m.sample(time.Now())
	m.Stop()
	closed = true
	m.sample(time.Now())
	var none *Monitor
	none.Event()
	none.Stop()
}

func TestRate(t *testing.T) {
	var p Program
	p.rate(runs{100, time.Second}, runs{300, time.Second + 200*time.Microsecond}, 2)
	if *p.Runs != 100 || *p.AvgNS != 1000 || *p.CPU < 0.00999 || *p.CPU > 0.01001 {
		t.Errorf("runs %v, avg %v, cpu %v", *p.Runs, *p.AvgNS, *p.CPU)
	}
	p = Program{}
	p.rate(runs{5, 5}, runs{5, 5}, 2)
	if *p.Runs != 0 || p.AvgNS != nil {
		t.Error("a program that did not run has no average")
	}
}
