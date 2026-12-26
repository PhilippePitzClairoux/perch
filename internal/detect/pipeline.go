package detect

import (
	"slices"
	"sync"

	"github.com/perch/perch/internal/event"
)

// job is one event on its way through the rules.
type job struct {
	ev    event.Event
	ctx   *Ctx
	rules []handler // still to be compared
	hits  []hit
	done  chan struct{} // closed once compared; nil if there is nothing to compare
}

// hit is a rule that matched. finding is nil if Found has yet to be asked.
type hit struct {
	h       *handler
	finding *Finding
}

// match compares the event with the rules that need nothing else.
func (j *job) match() {
	for i := range j.rules {
		h := &j.rules[i]
		if h.match.Match(j.ctx, j.ev) {
			j.hits = append(j.hits, hit{h: h})
		}
	}
}

// finish raises the alerts of j, in the order of the rules.
func (e *Engine) finish(j *job) {
	slices.SortFunc(j.hits, func(a, b hit) int { return a.h.order - b.h.order })
	for _, x := range j.hits {
		f := x.finding
		if f == nil {
			f = x.h.match.Found(j.ctx, j.ev)
		}
		if f != nil {
			e.fire(x.h.rule.Meta(), f, j.ev.Hdr(), j.ev, j.ctx.snap)
		}
	}
}

// maxJobs bounds the events between Handle and their alerts. Handle waits when
// there are more.
const maxJobs = 4096

// pipeline compares events on several goroutines and finishes them on one more,
// in the order in which they came.
type pipeline struct {
	work  chan *job // for the workers, in any order
	order chan *job // all of them, for the last goroutine
	wg    sync.WaitGroup
}

// Start makes Handle leave the comparison with Matcher rules to n goroutines.
// Call it at most once, and not at the same time as Handle.
func (e *Engine) Start(n int) {
	p := &pipeline{work: make(chan *job, maxJobs), order: make(chan *job, maxJobs)}
	for range n {
		p.wg.Go(func() {
			for j := range p.work {
				j.match()
				close(j.done)
			}
		})
	}
	p.wg.Go(func() {
		for j := range p.order {
			if j.done != nil {
				<-j.done
			}
			e.finish(j)
		}
	})
	e.pipe = p
}

func (p *pipeline) add(j *job) {
	if len(j.rules) > 0 {
		j.done = make(chan struct{})
		p.work <- j
	}
	p.order <- j
}

func (p *pipeline) close() {
	close(p.work)
	close(p.order)
	p.wg.Wait()
}
