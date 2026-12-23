// Package sink delivers alert changes from the outbox. Each sink reads with
// its own cursor, so sinks can be added, paused or removed without the
// others noticing, and a sink that was down catches up when it's back.
package sink

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/module"
)

// Spec is a configured sink plus where a new one starts reading.
type Spec struct {
	Sink module.Sink
	From string // "start" (default): everything still in the outbox; "now": only new changes
}

// SplitFrom removes the runner's own "from" key from a sink's JSON before
// the sink parses it.
func SplitFrom(raw json.RawMessage) (json.RawMessage, string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, "", err
	}
	var from string
	if v, ok := m["from"]; ok {
		if err := json.Unmarshal(v, &from); err != nil {
			return nil, "", err
		}
		delete(m, "from")
	}
	b, err := json.Marshal(m)
	return b, from, err
}

type Runner struct {
	store alertstore.Store
	specs []Spec
	log   *slog.Logger
	wake  []chan struct{}
}

func NewRunner(store alertstore.Store, specs []Spec, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	r := &Runner{store: store, specs: specs, log: log}
	for range specs {
		r.wake = append(r.wake, make(chan struct{}, 1))
	}
	return r
}

// Names lists the sinks, for outbox pruning.
func (r *Runner) Names() []string {
	var n []string
	for _, s := range r.specs {
		n = append(n, s.Sink.Name())
	}
	return n
}

// Init places new sinks' cursors.
func (r *Runner) Init(ctx context.Context) error {
	for _, s := range r.specs {
		c, err := r.store.Cursor(ctx, s.Sink.Name())
		if err != nil {
			return err
		}
		if c == 0 && s.From == "now" {
			last, err := r.store.LastSeq(ctx)
			if err != nil {
				return err
			}
			if err := r.store.SetCursor(ctx, s.Sink.Name(), last); err != nil {
				return err
			}
		}
	}
	return nil
}

// Run delivers until ctx ends.
func (r *Runner) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for i, s := range r.specs {
		wg.Go(func() { r.loop(ctx, s.Sink, r.wake[i]) })
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.store.Changed():
				for _, w := range r.wake {
					select {
					case w <- struct{}{}:
					default:
					}
				}
			}
		}
	}()
	wg.Wait()
}

func (r *Runner) loop(ctx context.Context, s module.Sink, wake chan struct{}) {
	backoff := time.Second
	for ctx.Err() == nil {
		n, err := r.deliver(ctx, s)
		if err != nil {
			r.log.Warn("sink delivery failed; will retry", "sink", s.Name(), "err", err, "in", backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		if n > 0 {
			continue // more may be waiting
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-time.After(2 * time.Second): // also catches changes from other processes (the CLI)
		}
	}
}

// deliver sends one batch and advances the cursor.
func (r *Runner) deliver(ctx context.Context, s module.Sink) (int, error) {
	cur, err := r.store.Cursor(ctx, s.Name())
	if err != nil {
		return 0, err
	}
	entries, err := r.store.OutboxAfter(ctx, cur, 500)
	if err != nil || len(entries) == 0 {
		return 0, err
	}
	if err := s.Write(ctx, entries); err != nil {
		return 0, err
	}
	return len(entries), r.store.SetCursor(ctx, s.Name(), entries[len(entries)-1].Seq)
}

// Drain delivers everything outstanding once, for replay and shutdown.
func (r *Runner) Drain(ctx context.Context) error {
	for _, s := range r.specs {
		for {
			n, err := r.deliver(ctx, s.Sink)
			if err != nil {
				return err
			}
			if n == 0 {
				break
			}
		}
	}
	return nil
}

// Reopen asks file sinks to reopen their files (after logrotate).
func (r *Runner) Reopen() {
	for _, s := range r.specs {
		if ro, ok := s.Sink.(module.Reopener); ok {
			if err := ro.Reopen(); err != nil {
				r.log.Warn("reopening sink", "sink", s.Sink.Name(), "err", err)
			}
		}
	}
}
