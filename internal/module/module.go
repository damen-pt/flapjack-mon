// Package module defines the interfaces Flapmon's pluggable parts implement
// and the registries that build them from configuration.
//
// A module registers a constructor by name in an init function:
//
//	func init() { module.Sources.Register("syslog", newSyslog) }
//
// and the pipeline file picks it with {"type": "syslog", ...}. Adding a
// module is: implement the interface, register it, import the package.
package module

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

// Env is what constructors get besides their own JSON.
type Env struct {
	StateDir  string // writable directory for module state
	ConfigDir string // directory of the config file, for relative paths
	Log       *slog.Logger
}

// Source produces events until ctx ends.
type Source interface {
	Name() string
	Run(ctx context.Context, in *Input) error
}

// Detector looks at every event and emits findings.
type Detector interface {
	Name() string
	Observe(e *event.Event, emit func(event.Finding))
}

// Ticker is a detector that also needs a clock: rate windows close on time,
// not on events. now is the pipeline clock (wall time live, log time in
// replay).
type Ticker interface {
	Tick(now time.Time, emit func(event.Finding))
}

// Starter detectors run in the background (an external process, a network
// call) and emit findings on their own schedule. Start is called once before
// the first event; emit is safe to call from any goroutine.
type Starter interface {
	Start(ctx context.Context, emit func(event.Finding))
}

// Stateful modules persist across restarts. Save is called periodically and
// on shutdown; Load once at start, before the first event.
type Stateful interface {
	Save() ([]byte, error)
	Load([]byte) error
}

// Sink delivers alert changes from the outbox. Write gets entries in order
// and must return nil only when they are durably delivered; the entries are
// retried otherwise (at-least-once).
type Sink interface {
	Name() string
	Write(ctx context.Context, entries []event.OutboxEntry) error
}

// Exporter receives copies of processed events and sealed activity
// summaries, in batches, off the hot path (package export runs it).
// Export returns nil once the batch is delivered.
type Exporter interface {
	Name() string
	Export(ctx context.Context, recs []Record) error
}

// Record is one exported row: Kind is "event" or "activity", Key what to
// partition by (the node for events), Value the row as JSON.
type Record struct {
	Kind  string
	Key   string
	Value []byte
}

// Reopener sinks reopen files on SIGHUP (logrotate).
type Reopener interface{ Reopen() error }

// Input is the queue between sources and the pipeline.
type Input struct {
	C       chan event.Event
	dropped atomic.Int64
	total   atomic.Int64
}

func NewInput(size int) *Input { return &Input{C: make(chan event.Event, size)} }

// Send blocks until the event is queued or ctx ends. Use it where the sender
// can wait (TCP, files, HTTP after the busy check).
func (in *Input) Send(ctx context.Context, e event.Event) error {
	select {
	case in.C <- e:
		in.total.Add(1)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Offer queues the event if there is room and drops it otherwise. Use it
// where the sender can't wait (UDP).
func (in *Input) Offer(e event.Event) bool {
	select {
	case in.C <- e:
		in.total.Add(1)
		return true
	default:
		in.dropped.Add(1)
		return false
	}
}

// Busy reports whether the queue is over 90% full; HTTP sources answer 429
// then, so the forwarder keeps the data in its own queue.
func (in *Input) Busy() bool { return len(in.C) > cap(in.C)*9/10 }

func (in *Input) Dropped() int64  { return in.dropped.Load() }
func (in *Input) Received() int64 { return in.total.Load() }

// Factory builds a module from its JSON configuration.
type Factory[T any] func(raw json.RawMessage, env Env) (T, error)

// Registry maps module type names to factories.
type Registry[T any] struct {
	kind string
	mu   sync.RWMutex
	m    map[string]Factory[T]
}

func (r *Registry[T]) Register(name string, f Factory[T]) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]Factory[T]{}
	}
	if _, dup := r.m[name]; dup {
		panic(fmt.Sprintf("%s %q registered twice", r.kind, name))
	}
	r.m[name] = f
}

// Names lists registered types, sorted.
func (r *Registry[T]) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var names []string
	for n := range r.m {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// New builds a module from JSON with a "type" field.
func (r *Registry[T]) New(raw json.RawMessage, env Env) (T, error) {
	var zero T
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return zero, fmt.Errorf("%s: %w", r.kind, err)
	}
	if head.Type == "" {
		return zero, fmt.Errorf("%s: missing \"type\" (one of %v)", r.kind, r.Names())
	}
	r.mu.RLock()
	f, ok := r.m[head.Type]
	r.mu.RUnlock()
	if !ok {
		return zero, fmt.Errorf("%s: unknown type %q (one of %v)", r.kind, head.Type, r.Names())
	}
	m, err := f(raw, env)
	if err != nil {
		return zero, fmt.Errorf("%s %q: %w", r.kind, head.Type, err)
	}
	return m, nil
}

var (
	Sources   = &Registry[Source]{kind: "source"}
	Detectors = &Registry[Detector]{kind: "detector"}
	Sinks     = &Registry[Sink]{kind: "sink"}
	Exporters = &Registry[Exporter]{kind: "exporter"}
)

// Strict decodes a module's JSON, rejecting unknown fields so typos in the
// pipeline file fail loudly. The "type" field is allowed.
func Strict(raw json.RawMessage, v any) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	delete(m, "type")
	b, _ := json.Marshal(m)
	dec := json.NewDecoder(bytesReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New(trimJSONErr(err.Error()))
	}
	return nil
}
