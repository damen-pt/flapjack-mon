// Package export copies processed events and sealed activity summaries off
// the hot path: to Kafka, to hourly JSON-lines files, to anything that
// implements module.Exporter. Exporters get batches from a bounded queue on
// their own goroutine; when one falls behind, records are dropped and
// counted rather than slowing detection.
package export

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/damen-pt/flapmon/internal/activity"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
)

// Schema is the version of the row shapes below. Bump it when a column
// changes meaning; consumers keep it per row.
const Schema = 1

// TimeFormat is UTC with milliseconds, which ClickHouse's DateTime64(3)
// reads by default and every other tool parses.
const TimeFormat = "2006-01-02 15:04:05.000"

// EventRow is one processed event: parsed, named, labelled, templated and
// tagged, flat enough for a column store.
type EventRow struct {
	EventID    string            `json:"event_id"`
	Schema     int               `json:"schema"`
	Cluster    string            `json:"cluster"`
	Time       string            `json:"time"`
	Received   string            `json:"received"`
	Node       string            `json:"node"`
	Source     string            `json:"source"`
	Facility   string            `json:"facility"`
	Severity   string            `json:"severity"`
	App        string            `json:"app"`
	PID        int               `json:"pid"`
	Message    string            `json:"message"`
	Template   string            `json:"template"`
	TemplateID string            `json:"template_id"`
	Actor      string            `json:"actor"`
	Session    string            `json:"session"`
	Job        string            `json:"job"`
	Rule       string            `json:"rule"`
	Labels     map[string]string `json:"labels"`
	Fields     map[string]string `json:"fields"`
}

// ActivityRow is a sealed session or job.
type ActivityRow struct {
	Schema    int            `json:"schema"`
	Cluster   string         `json:"cluster"`
	Kind      string         `json:"kind"`
	Key       string         `json:"key"`
	Actor     string         `json:"actor"`
	UID       string         `json:"uid"`
	Nodes     []string       `json:"nodes"`
	Start     string         `json:"start"`
	End       string         `json:"end"`
	Seconds   float64        `json:"seconds"`
	State     string         `json:"state"`
	ExitCode  string         `json:"exit_code"`
	From      string         `json:"from"`
	Events    int64          `json:"events"`
	Apps      map[string]int `json:"apps"`
	Severity  map[string]int `json:"severity"`
	Templates int            `json:"templates"`
	Privilege int            `json:"privilege"`
	Commands  []string       `json:"commands"`
	Rules     map[string]int `json:"rules"`
}

// Row builds an event row. The id is a hash of what identifies the line,
// so a line delivered twice (a forwarder retry, a replayed Kafka offset)
// gets the same id and a store can deduplicate it.
func Row(cluster string, e *event.Event) EventRow {
	if c := e.Labels["cluster"]; c != "" {
		cluster = c // the node's own label wins over the daemon's default
	}
	r := EventRow{
		Schema: Schema, Cluster: cluster, Time: e.Time.UTC().Format(TimeFormat), Received: e.Received.UTC().Format(TimeFormat),
		Node: e.Node, Source: e.Source, Facility: e.Facility, Severity: e.Severity, App: e.App, PID: e.PID,
		Message: e.Message, Template: e.Template, TemplateID: e.TemplateID,
		Actor: e.Get(activity.FieldActor), Session: e.Get(activity.FieldSession), Job: e.Get(activity.FieldJob),
		Rule: e.Get("flapmon.rule"), Labels: e.Labels, Fields: map[string]string{},
	}
	if r.Labels == nil {
		r.Labels = map[string]string{}
	}
	for k := range e.Fields {
		switch k {
		case activity.FieldActor, activity.FieldSession, activity.FieldJob, "flapmon.rule":
			continue
		}
		r.Fields[k] = e.Get("fields." + k)
	}
	h := sha256.New()
	for _, s := range []string{e.Node, e.Time.UTC().Format(time.RFC3339Nano), e.Source, e.App, strconv.Itoa(e.PID), e.Message, e.Raw} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	r.EventID = hex.EncodeToString(h.Sum(nil)[:12])
	return r
}

// SummaryRow builds an activity row.
func SummaryRow(cluster string, s activity.Summary) ActivityRow {
	r := ActivityRow{
		Schema: Schema, Cluster: cluster, Kind: s.Kind, Key: s.Key, Actor: s.Actor, UID: s.UID, Nodes: s.Nodes,
		Start: s.Start.UTC().Format(TimeFormat), End: s.End.UTC().Format(TimeFormat), Seconds: s.Seconds,
		State: s.State, ExitCode: s.ExitCode, From: s.From, Events: s.Events, Apps: s.Apps, Severity: s.Severity,
		Templates: s.Templates, Privilege: s.Privilege, Commands: s.Commands, Rules: s.Rules,
	}
	if r.Nodes == nil {
		r.Nodes = []string{}
	}
	if r.Commands == nil {
		r.Commands = []string{}
	}
	for _, m := range []*map[string]int{&r.Apps, &r.Severity, &r.Rules} {
		if *m == nil {
			*m = map[string]int{}
		}
	}
	return r
}

// Config is the "export" block of the pipeline file.
type Config struct {
	Cluster string            `json:"cluster,omitempty"` // cluster name for rows whose node has no "cluster" label
	Queue   int               `json:"queue,omitempty"`   // records buffered per exporter (default 100000)
	Batch   int               `json:"batch,omitempty"`   // records per write (default 1000)
	Events  *bool             `json:"events,omitempty"`  // export every event (default true)
	To      []json.RawMessage `json:"to"`                // exporters: {"type": "kafka", ...}, {"type": "jsonl", ...}
}

// Runner fans records out to the exporters. The pipeline hands it events
// and summaries; a dispatcher goroutine encodes them once and queues them
// for each exporter, so encoding costs the pipeline nothing.
type Runner struct {
	cfg     Config
	outs    []*out
	log     *slog.Logger
	wg      sync.WaitGroup
	in      chan item
	dropped atomic.Int64 // dropped before encoding: the dispatcher fell behind
}

type item struct {
	ev  event.Event
	sum *activity.Summary
}

type out struct {
	x                       module.Exporter
	ch                      chan module.Record
	sent, dropped, failures atomic.Int64
}

// New builds the exporters; nil when none are configured.
func New(cfg Config, env module.Env) (*Runner, error) {
	if len(cfg.To) == 0 {
		return nil, nil
	}
	if cfg.Queue <= 0 {
		cfg.Queue = 100000
	}
	if cfg.Batch <= 0 {
		cfg.Batch = 1000
	}
	r := &Runner{cfg: cfg, log: env.Log, in: make(chan item, cfg.Queue)}
	if r.log == nil {
		r.log = slog.Default()
	}
	for _, raw := range cfg.To {
		x, err := module.Exporters.New(raw, env)
		if err != nil {
			return nil, err
		}
		r.outs = append(r.outs, &out{x: x, ch: make(chan module.Record, cfg.Queue)})
	}
	return r, nil
}

// EventsOn reports whether every event is exported.
func (r *Runner) EventsOn() bool { return r != nil && (r.cfg.Events == nil || *r.cfg.Events) }

// Event queues a copy of one event. Its maps are shared, so nothing may
// change them afterwards; the pipeline calls this once detectors are done.
func (r *Runner) Event(e *event.Event) {
	if !r.EventsOn() {
		return
	}
	select {
	case r.in <- item{ev: *e}:
	default:
		r.dropped.Add(1)
	}
}

// Activity queues one sealed summary. Summaries are few and each is the
// only record of a session or job, so this waits briefly rather than drop.
func (r *Runner) Activity(s activity.Summary) {
	if r == nil {
		return
	}
	select {
	case r.in <- item{sum: &s}:
	case <-time.After(time.Second):
		r.dropped.Add(1)
	}
}

func (r *Runner) dispatch(ctx context.Context) {
	encode := func(it item) {
		var rec module.Record
		var err error
		if it.sum != nil {
			rec = module.Record{Kind: "activity", Key: it.sum.Kind + "|" + it.sum.Key}
			rec.Value, err = json.Marshal(SummaryRow(r.cfg.Cluster, *it.sum))
		} else {
			rec = module.Record{Kind: "event", Key: it.ev.Node}
			rec.Value, err = json.Marshal(Row(r.cfg.Cluster, &it.ev))
		}
		if err == nil {
			r.put(rec)
		}
	}
	for {
		select {
		case it := <-r.in:
			encode(it)
		case <-ctx.Done():
			for {
				select {
				case it := <-r.in:
					encode(it)
					continue
				default:
				}
				return
			}
		}
	}
}

func (r *Runner) put(rec module.Record) {
	for _, o := range r.outs {
		select {
		case o.ch <- rec:
		default:
			o.dropped.Add(1)
		}
	}
}

// Start runs the exporters until ctx ends, then drains what's queued; Wait
// returns when they are done.
func (r *Runner) Start(ctx context.Context) {
	if r == nil {
		return
	}
	dctx, stopOuts := context.WithCancel(context.Background())
	var dispatched sync.WaitGroup
	dispatched.Go(func() { r.dispatch(ctx) })
	// The exporters stop only after the dispatcher has queued everything.
	go func() { dispatched.Wait(); stopOuts() }()
	for _, o := range r.outs {
		r.wg.Go(func() { r.run(dctx, o) })
	}
}

func (r *Runner) run(ctx context.Context, o *out) {
	batch := make([]module.Record, 0, r.cfg.Batch)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	flush := func(wctx context.Context) {
		if len(batch) == 0 {
			return
		}
		var err error
		for attempt := range 3 {
			if err = o.x.Export(wctx, batch); err == nil {
				o.sent.Add(int64(len(batch)))
				break
			}
			if wctx.Err() != nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
		}
		if err != nil {
			o.failures.Add(1)
			o.dropped.Add(int64(len(batch)))
			r.log.Warn("export failed; batch dropped", "exporter", o.x.Name(), "records", len(batch), "err", err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case rec := <-o.ch:
			batch = append(batch, rec)
			if len(batch) >= r.cfg.Batch {
				flush(ctx)
			}
		case <-tick.C:
			flush(ctx)
		case <-ctx.Done():
			dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		drain:
			for {
				select {
				case rec := <-o.ch:
					batch = append(batch, rec)
					if len(batch) >= r.cfg.Batch {
						flush(dctx)
					}
				default:
					break drain
				}
			}
			flush(dctx)
			cancel()
			if c, ok := o.x.(interface{ Close() error }); ok {
				c.Close()
			}
			return
		}
	}
}

// Wait returns once every exporter has drained after ctx ended.
func (r *Runner) Wait() {
	if r != nil {
		r.wg.Wait()
	}
}

type Stats struct {
	Name     string `json:"name"`
	Sent     int64  `json:"sent"`
	Dropped  int64  `json:"dropped"`
	Failures int64  `json:"failures"`
	Queued   int    `json:"queued"`
}

func (r *Runner) Stats() []Stats {
	if r == nil {
		return nil
	}
	var s []Stats
	for _, o := range r.outs {
		s = append(s, Stats{Name: o.x.Name(), Sent: o.sent.Load(), Dropped: o.dropped.Load() + r.dropped.Load(),
			Failures: o.failures.Load(), Queued: len(o.ch) + len(r.in)})
	}
	return s
}
