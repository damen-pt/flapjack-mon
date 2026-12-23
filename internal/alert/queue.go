package alert

import (
	"container/heap"
	"sync"

	"github.com/damen-pt/flapmon/internal/event"
)

// job is one alert waiting for the model.
type job struct {
	id       string
	f        event.Finding
	context  []event.Event
	runbook  string
	incident string
	suspect  bool // its text matches an injection pattern
	prio     int
	seq      int64
}

// reviewQueue hands the most urgent alert to the next free review worker:
// a security alert never waits behind a storm of disk warnings. Equal
// priorities go first in, first out.
type reviewQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	h      jobHeap
	max    int
	seq    int64
	closed bool
}

func newReviewQueue(max int) *reviewQueue {
	q := &reviewQueue{max: max}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push adds a job; false when the queue is full or closed.
func (q *reviewQueue) push(j job) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || len(q.h) >= q.max {
		return false
	}
	q.seq++
	j.seq = q.seq
	heap.Push(&q.h, j)
	q.cond.Signal()
	return true
}

// pop waits for the most urgent job and takes up to group-1 more queued
// jobs of the same incident and detector with it, so a storm of one cause
// is reviewed once. It returns nil once the queue is closed and empty.
func (q *reviewQueue) pop(group int) []job {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.h) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.h) == 0 {
		return nil
	}
	lead := heap.Pop(&q.h).(job)
	out := []job{lead}
	if group > 1 && lead.incident != "" {
		kept := q.h[:0]
		for _, j := range q.h {
			// Never mix suspected injection with clean alerts: the clean
			// ones would inherit the flag, or the injection would be diluted.
			if len(out) < group && j.incident == lead.incident && j.f.Detector == lead.f.Detector && j.suspect == lead.suspect {
				out = append(out, j)
			} else {
				kept = append(kept, j)
			}
		}
		q.h = kept
		heap.Init(&q.h)
	}
	return out
}

func (q *reviewQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.h)
}

func (q *reviewQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

type jobHeap []job

func (h jobHeap) Len() int { return len(h) }
func (h jobHeap) Less(i, j int) bool {
	if h[i].prio != h[j].prio {
		return h[i].prio > h[j].prio
	}
	return h[i].seq < h[j].seq
}
func (h jobHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *jobHeap) Push(x any)   { *h = append(*h, x.(job)) }
func (h *jobHeap) Pop() any {
	old := *h
	j := old[len(old)-1]
	*h = old[:len(old)-1]
	return j
}
