// Package ring keeps recent raw events per node so triage can show what
// happened around a finding. It is bounded by age and by total size,
// whichever is hit first.
package ring

import (
	"slices"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

type Config struct {
	Retain   units.Duration `json:"retain"`    // default 60m
	MaxBytes units.ByteSize `json:"max_bytes"` // default 1GiB
}

func (c *Config) Defaults() {
	if c.Retain <= 0 {
		c.Retain = units.Duration(60 * time.Minute)
	}
	if c.MaxBytes <= 0 {
		c.MaxBytes = 1 << 30
	}
}

type deque[T any] struct {
	items []T
	head  int
}

func (d *deque[T]) len() int { return len(d.items) - d.head }

func (d *deque[T]) front() T { return d.items[d.head] }

func (d *deque[T]) pop() T {
	var zero T
	e := d.items[d.head]
	d.items[d.head] = zero
	d.head++
	if d.head > 1024 && d.head > len(d.items)/2 {
		d.items = slices.Clone(d.items[d.head:])
		d.head = 0
	}
	return e
}

type arrival struct {
	node     string
	received time.Time
}

// Ring is safe for concurrent use.
type Ring struct {
	cfg       Config
	mu        sync.Mutex
	nodes     map[string]*deque[event.Event]
	order     deque[arrival] // global arrival order, for size eviction
	bytes     int64
	truncated int64 // events evicted by the size cap before their age
}

func New(cfg Config) *Ring {
	cfg.Defaults()
	return &Ring{cfg: cfg, nodes: map[string]*deque[event.Event]{}}
}

// Add stores an event. now is the pipeline clock.
func (r *Ring) Add(e event.Event, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.nodes[e.Node]
	if d == nil {
		d = &deque[event.Event]{}
		r.nodes[e.Node] = d
	}
	d.items = append(d.items, e)
	r.order.items = append(r.order.items, arrival{e.Node, e.Received})
	r.bytes += int64(e.Size())
	r.expire(now)
}

func (r *Ring) expire(now time.Time) {
	cutoff := now.Add(-r.cfg.Retain.D())
	for r.order.len() > 0 {
		o := r.order.front()
		overSize := r.bytes > int64(r.cfg.MaxBytes)
		if !overSize && !o.received.Before(cutoff) {
			return
		}
		r.order.pop()
		d := r.nodes[o.node]
		e := d.pop()
		r.bytes -= int64(e.Size())
		if overSize && !e.Received.Before(cutoff) {
			r.truncated++
		}
		if d.len() == 0 {
			delete(r.nodes, o.node)
		}
	}
}

// Around returns up to limit events from node within window of t, nearest
// first in time but returned in time order. Events matching prefer (same
// template or pid) are kept ahead of others when trimming.
func (r *Ring) Around(node string, t time.Time, window time.Duration, limit int, prefer func(*event.Event) bool) []event.Event {
	r.mu.Lock()
	d := r.nodes[node]
	var out []event.Event
	if d != nil {
		for i := d.head; i < len(d.items); i++ {
			e := &d.items[i]
			if dt := e.Time.Sub(t); dt >= -window && dt <= window {
				out = append(out, *e)
			}
		}
	}
	r.mu.Unlock()
	if limit > 0 && len(out) > limit {
		abs := func(e *event.Event) time.Duration {
			dt := e.Time.Sub(t)
			if dt < 0 {
				return -dt
			}
			return dt
		}
		slices.SortStableFunc(out, func(a, b event.Event) int {
			pa, pb := prefer != nil && prefer(&a), prefer != nil && prefer(&b)
			if pa != pb {
				if pa {
					return -1
				}
				return 1
			}
			ra, rb := event.SeverityRank(a.Severity) <= 4, event.SeverityRank(b.Severity) <= 4
			if ra != rb {
				if ra {
					return -1
				}
				return 1
			}
			return int(abs(&a) - abs(&b))
		})
		out = out[:limit]
	}
	slices.SortStableFunc(out, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	return out
}

// Stats reports the ring's size.
type Stats struct {
	Nodes     int   `json:"nodes"`
	Events    int   `json:"events"`
	Bytes     int64 `json:"bytes"`
	Truncated int64 `json:"truncated"` // evicted early by the size cap
}

func (r *Ring) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Stats{Nodes: len(r.nodes), Events: r.order.len(), Bytes: r.bytes, Truncated: r.truncated}
}

// Scan calls fn for every event, on any node, within window of t. fn must
// not keep the pointer or call back into the ring.
func (r *Ring) Scan(t time.Time, window time.Duration, fn func(*event.Event)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.nodes {
		for i := d.head; i < len(d.items); i++ {
			e := &d.items[i]
			if dt := e.Time.Sub(t); dt >= -window && dt <= window {
				fn(e)
			}
		}
	}
}
