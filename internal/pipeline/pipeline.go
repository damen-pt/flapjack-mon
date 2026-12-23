// Package pipeline wires Flapmon's modules together and runs them:
//
//	sources → audit records joined → enrich → mine → ring → detectors → alert manager (triage) → store → sinks
//
// One goroutine processes events in order, so detectors need no locking for
// their own per-event state; sources, triage and sinks run concurrently.
package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/damen-pt/flapmon/internal/activity"
	"github.com/damen-pt/flapmon/internal/alert"
	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/api"
	"github.com/damen-pt/flapmon/internal/audit"
	"github.com/damen-pt/flapmon/internal/config"
	"github.com/damen-pt/flapmon/internal/enrich"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/export"
	"github.com/damen-pt/flapmon/internal/learn"
	"github.com/damen-pt/flapmon/internal/mine"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/ring"
	"github.com/damen-pt/flapmon/internal/risk"
	"github.com/damen-pt/flapmon/internal/sink"
	"github.com/damen-pt/flapmon/internal/triage"

	// Built-in modules register themselves.
	"github.com/damen-pt/flapmon/internal/detect"
	_ "github.com/damen-pt/flapmon/internal/source"
)

type Options struct {
	NoTriage bool // skip the model even if configured
	Replay   bool // the clock is log time, not wall time; findings never dropped
}

type Pipeline struct {
	cfg  *config.Config
	opt  Options
	log  *slog.Logger
	env  module.Env
	in   *module.Input
	srcs []module.Source

	audit     *audit.Assembler // nil when disabled
	enrich    *enrich.Enricher
	miner     *mine.Miner
	activity  *activity.Tracker
	risk      *risk.Scorer   // nil when disabled
	learn     *learn.Learner // nil when disabled
	export    *export.Runner
	ring      *ring.Ring
	detectors []module.Detector
	store     alertstore.Store
	pool      *triage.Pool // nil without triage
	alerts    *alert.Manager
	sinks     *sink.Runner
	api       *api.Server

	findings  []event.Finding // reused by handle
	processed atomic.Int64
	ignored   atomic.Int64 // Flapmon's own log lines
	clock     time.Time
	lastTick  time.Time
	started   time.Time
}

// New builds every module from the config and opens the alert store.
func New(cfg *config.Config, log *slog.Logger, opt Options) (*Pipeline, error) {
	if log == nil {
		log = slog.Default()
	}
	if err := os.MkdirAll(cfg.StateDir, 0o750); err != nil {
		return nil, err
	}
	p := &Pipeline{cfg: cfg, opt: opt, log: log, in: module.NewInput(cfg.Queue)}
	p.env = module.Env{StateDir: cfg.StateDir, ConfigDir: cfg.Dir, Log: log}
	var err error
	if p.enrich, err = enrich.New(cfg.Enrich); err != nil {
		return nil, fmt.Errorf("enrich: %w", err)
	}
	if !cfg.Audit.Disabled {
		p.audit = audit.New(cfg.Audit)
	}
	p.miner = mine.New(cfg.Miner)
	if !cfg.Activity.Disabled {
		p.activity = activity.New(cfg.Activity)
	}
	if !cfg.Risk.Disabled {
		if p.risk, err = risk.New(cfg.Risk); err != nil {
			return nil, err
		}
	}
	if p.export, err = export.New(cfg.Export, p.env); err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	p.ring = ring.New(cfg.Ring)
	if !opt.Replay {
		for _, raw := range cfg.Sources {
			s, err := module.Sources.New(raw, p.env)
			if err != nil {
				return nil, err
			}
			p.srcs = append(p.srcs, s)
		}
	}
	for _, raw := range cfg.Detectors {
		d, err := module.Detectors.New(raw, p.env)
		if err != nil {
			return nil, err
		}
		p.detectors = append(p.detectors, d)
	}
	var reviewer alert.Reviewer
	if cfg.Triage.Enabled() && !opt.NoTriage {
		pool, err := triage.New(cfg.Triage)
		if err != nil {
			return nil, fmt.Errorf("triage: %w", err)
		}
		reviewer = pool
		p.pool = pool
	}
	var specs []sink.Spec
	for _, raw := range cfg.Sinks {
		r, from, err := sink.SplitFrom(raw)
		if err != nil {
			return nil, fmt.Errorf("sink: %w", err)
		}
		s, err := module.Sinks.New(r, p.env)
		if err != nil {
			return nil, err
		}
		specs = append(specs, sink.Spec{Sink: s, From: from})
	}
	store, err := alertstore.Open(cfg.Alerts.DB, alertstore.Options{})
	if err != nil {
		return nil, err
	}
	p.store = store
	if !cfg.Learn.Disabled {
		if p.learn, err = learn.New(cfg.Learn, learn.Path(cfg.StateDir), log); err != nil {
			return nil, err
		}
	}
	acfg := alert.Config{
		Coalesce: cfg.Alerts.Coalesce.D(), Block: opt.Replay, StoreFirst: cfg.Alerts.StoreFirstOn(),
		Incidents: cfg.Alerts.Incidents, Runbooks: cfg.Alerts.Runbooks,
		Baseline: p.learn.Context,
	}
	for _, d := range p.detectors {
		if a, ok := d.(alert.Annotator); ok {
			acfg.Annotate = a
		}
	}
	p.alerts = alert.NewManager(acfg, store, reviewer, p.ring, log)
	if cfg.API != nil && !opt.Replay {
		if p.api, err = api.New(*cfg.API, p.ring, func() any { return p.Stats() }); err != nil {
			return nil, err
		}
	}
	p.sinks = sink.NewRunner(store, specs, log)
	return p, nil
}

// Store gives the CLI access to the pipeline's store (replay summaries).
func (p *Pipeline) Store() alertstore.Store { return p.store }

// Reopen reopens sink files after logrotate.
func (p *Pipeline) Reopen() { p.sinks.Reopen() }

// Run processes events from the configured sources until ctx ends. A source
// that fails stops the daemon, so systemd restarts it and the failure is
// visible.
func (p *Pipeline) Run(ctx context.Context) error {
	p.started = time.Now()
	p.loadState()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	stopModels := p.startModels(false)
	defer stopModels()
	p.alerts.Start(ctx)
	if err := p.sinks.Init(ctx); err != nil {
		return err
	}
	sinkCtx, stopSinks := context.WithCancel(context.Background())
	sinksDone := make(chan struct{})
	go func() { p.sinks.Run(sinkCtx); close(sinksDone) }()
	exportCtx, stopExport := context.WithCancel(context.Background())
	p.export.Start(exportCtx)
	p.startDetectors(ctx)
	if p.api != nil {
		go func() {
			if err := p.api.Run(ctx); err != nil {
				cancel(fmt.Errorf("api: %w", err))
			}
		}()
	}

	srcCtx, stopSources := context.WithCancel(ctx)
	var srcWG sync.WaitGroup
	for _, s := range p.srcs {
		srcWG.Go(func() {
			if err := s.Run(srcCtx, p.in); err != nil && srcCtx.Err() == nil {
				cancel(fmt.Errorf("%s: %w", s.Name(), err))
			}
		})
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastSave, lastVacuum, lastStats := time.Now(), time.Time{}, time.Now()
	p.vacuum(ctx)
	p.writeStats()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case e := <-p.in.C:
			p.process(e)
		case now := <-tick.C:
			p.clock = now
			p.tick(now)
			if now.Sub(lastSave) > time.Minute {
				p.saveState()
				lastSave = now
			}
			if now.Second()%10 == 0 {
				p.writeStats()
			}
			if now.Sub(lastStats) > 5*time.Minute {
				p.logStats()
				lastStats = now
			}
			if now.Sub(lastVacuum) > time.Hour {
				p.vacuum(ctx)
				p.checkAccuracy(ctx, now)
				lastVacuum = now
			}
		}
	}
	cause := context.Cause(ctx)
	stopSources()
	srcWG.Wait()
	// Finish what's already queued.
	for {
		select {
		case e := <-p.in.C:
			p.process(e)
			continue
		default:
		}
		break
	}
	if p.audit != nil {
		p.audit.Flush(time.Now().Add(time.Hour), p.handle)
	}
	p.submit(p.learn.Release())
	p.alerts.Stop()
	stopExport()
	p.export.Wait()
	dctx, cancelDrain := context.WithTimeout(context.Background(), 10*time.Second)
	if err := p.sinks.Drain(dctx); err != nil {
		p.log.Warn("draining sinks", "err", err)
	}
	cancelDrain()
	stopSinks()
	<-sinksDone
	p.saveState()
	p.writeStats()
	p.logStats()
	if errors.Is(cause, context.Canceled) {
		return nil
	}
	return cause
}

// Replay runs log files through the pipeline with log time as the clock,
// then flushes everything and returns.
func (p *Pipeline) Replay(ctx context.Context, srcs []module.Source) error {
	p.started = time.Now()
	stopModels := p.startModels(true)
	defer stopModels()
	p.alerts.Start(ctx)
	if err := p.sinks.Init(ctx); err != nil {
		return err
	}
	p.startDetectors(ctx)
	exportCtx, stopExport := context.WithCancel(context.Background())
	defer stopExport()
	p.export.Start(exportCtx)
	for _, s := range srcs {
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx, p.in); close(p.in.C) }()
		for e := range p.in.C {
			if e.Time.IsZero() {
				e.Time = time.Now()
			}
			e.Received = e.Time
			p.process(e)
		}
		if err := <-done; err != nil {
			return fmt.Errorf("%s: %w", s.Name(), err)
		}
		p.in = module.NewInput(p.cfg.Queue)
	}
	// Close any open windows, and seal what's still open.
	p.submit(p.learn.Finish())
	if !p.clock.IsZero() {
		p.tick(p.clock.Add(24 * time.Hour))
	}
	if p.activity != nil {
		p.activity.Flush(p.export.Activity)
	}
	stopExport()
	p.export.Wait()
	p.alerts.Stop()
	return p.sinks.Drain(ctx)
}

// startModels runs the managed llama-servers, if any. They outlive the
// pipeline's context so findings still queued at shutdown get reviewed; the
// returned function stops them. A replay waits for the models to load first.
func (p *Pipeline) startModels(wait bool) func() {
	if p.pool == nil || !p.pool.Managed() {
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := p.pool.Start(ctx, p.log)
	if wait {
		if err := p.pool.WaitReady(ctx); err != nil {
			p.log.Warn("models not ready; findings will go out without review", "err", err)
		}
	}
	return func() { cancel(); done() }
}

func (p *Pipeline) startDetectors(ctx context.Context) {
	for _, d := range p.detectors {
		if s, ok := d.(module.Starter); ok {
			s.Start(ctx, p.alerts.Submit)
		}
	}
}

// process takes one event from a source. Audit records are held until
// their audit event is complete and then handled as one event.
func (p *Pipeline) process(e event.Event) {
	if e.Received.IsZero() {
		e.Received = time.Now()
	}
	if own(e.App) {
		p.ignored.Add(1)
		return
	}
	if p.audit != nil && p.audit.Add(e, p.handle) {
		return
	}
	p.handle(e)
}

// own reports Flapmon's own log lines, which come back when a forwarder on
// its host ships everything (journal-upload, rsyslog, its container's
// output). Each alert logs a line that is new to the miner, so watching them
// would raise an alert per alert, without end.
func own(app string) bool {
	return len(app) >= 7 && strings.EqualFold(app[:7], "flapmon") && (len(app) == 7 || app[7] == '-' || app[7] == '[')
}

func (p *Pipeline) handle(e event.Event) {
	p.enrich.Apply(&e)
	if e.Message != "" {
		e.Template, e.TemplateID = p.miner.Add(e.App, mine.MaskNode(e.Message, e.Node))
	}
	if e.Received.After(p.clock) {
		p.clock = e.Received
	}
	if p.activity != nil {
		p.activity.Apply(&e)
	}
	// Detectors may add fields to the event (a rule's named groups). Copies
	// of it in the ring and in findings' evidence share its Fields map, and
	// the alert manager reads both on its own goroutine. So the event goes
	// into the ring, and its findings to the manager, only once every
	// detector is done with it.
	findings := p.findings[:0]
	collect := func(f event.Finding) { findings = append(findings, f) }
	for _, d := range p.detectors {
		d.Observe(&e, collect)
	}
	if p.activity != nil {
		if r := e.Get(detect.RuleField); r != "" {
			p.activity.Rule(&e, r)
		}
	}
	// While a node boots, its baseline answers for what is merely unusual.
	findings = p.learn.Observe(&e, findings)
	// Each user's running risk: a finding that names someone adds to it,
	// and crossing a level raises one more finding about them.
	if p.risk != nil {
		for _, f := range findings {
			if _, more := p.risk.Observe(&e, f); more != nil {
				findings = append(findings, *more)
			}
		}
	}
	p.ring.Add(e, p.clock)
	p.export.Event(&e)
	p.submit(findings)
	clear(findings)
	p.findings = findings
	p.processed.Add(1)
	if p.opt.Replay && p.clock.Sub(p.lastTick) >= 5*time.Second {
		p.tick(p.clock)
	}
}

func (p *Pipeline) submit(findings []event.Finding) {
	for _, f := range findings {
		p.alerts.Submit(f)
	}
}

func (p *Pipeline) tick(now time.Time) {
	p.lastTick = now
	if p.audit != nil {
		p.audit.Flush(now, p.handle)
	}
	if p.activity != nil {
		p.activity.Tick(now, p.export.Activity)
	}
	p.risk.Tick(now)
	for _, d := range p.detectors {
		if t, ok := d.(module.Ticker); ok {
			t.Tick(now, func(f event.Finding) {
				if p.learn.Keep(f) {
					p.alerts.Submit(f)
				}
			})
		}
	}
	p.submit(p.learn.Tick(now))
}

// checkAccuracy raises a config alert for each model that dismissed too
// many alerts the admins confirmed real.
func (p *Pipeline) checkAccuracy(ctx context.Context, now time.Time) {
	ac := p.cfg.Alerts.Accuracy
	if p.pool == nil || ac.MaxMissed < 0 {
		return
	}
	outs, err := p.store.Outcomes(ctx, now.Add(-ac.Window.D()))
	if err != nil {
		p.log.Warn("accuracy check", "err", err)
		return
	}
	for _, s := range alertstore.Score(outs) {
		if s.Role == "shadow" || s.Kept+s.Missed < ac.MinLabels || s.MissRate <= ac.MaxMissed {
			continue
		}
		p.alerts.Submit(event.Finding{
			Time: now, Kind: event.Config, Detector: "triage.accuracy", Fingerprint: "triage.accuracy|" + s.Role + "|" + s.Model,
			Severity: event.Medium, Score: s.MissRate, Count: 1, Nodes: []string{},
			Summary: fmt.Sprintf("Model %s (%s) dismissed %d of %d alerts admins confirmed real in the last %s (%.0f%%)",
				s.Model, s.Role, s.Missed, s.Kept+s.Missed, ac.Window, 100*s.MissRate),
		})
	}
}

func (p *Pipeline) vacuum(ctx context.Context) {
	r, err := p.store.Vacuum(ctx, alertstore.Retention{
		Alerts: p.cfg.Alerts.Retention.D(), Evidence: p.cfg.Alerts.EvidenceRetention.D(), Outbox: p.cfg.Alerts.OutboxRetention.D(),
	}, p.sinks.Names())
	if err != nil {
		p.log.Warn("vacuum", "err", err)
		return
	}
	if r.Alerts+r.Evidence+r.Outbox+r.Mutes > 0 {
		p.log.Info("vacuum", "alerts", r.Alerts, "evidence", r.Evidence, "outbox", r.Outbox, "mutes", r.Mutes)
	}
}

// State files live in the state dir: miner.json and detector-<name>.json.
func (p *Pipeline) statePath(name string) string {
	return filepath.Join(p.cfg.StateDir, "state", strings.NewReplacer("/", "_", ":", "_").Replace(name)+".json")
}

func (p *Pipeline) loadState() {
	if b, err := os.ReadFile(p.statePath("miner")); err == nil {
		if err := p.miner.Restore(b); err != nil {
			p.log.Warn("restoring templates; starting fresh", "err", err)
		}
	}
	if p.activity != nil {
		if b, err := os.ReadFile(p.statePath("activity")); err == nil {
			if err := p.activity.Load(b); err != nil {
				p.log.Warn("restoring open sessions and jobs; starting fresh", "err", err)
			}
		}
	}
	if p.risk != nil {
		if b, err := os.ReadFile(p.statePath("risk")); err == nil {
			if err := p.risk.Load(b); err != nil {
				p.log.Warn("restoring risk scores; starting fresh", "err", err)
			}
		}
	}
	if p.learn != nil {
		if b, err := os.ReadFile(p.statePath("learn")); err == nil {
			if err := p.learn.Load(b); err != nil {
				p.log.Warn("restoring boots in progress; starting fresh", "err", err)
			}
		}
	}
	for _, d := range p.detectors {
		s, ok := d.(module.Stateful)
		if !ok {
			continue
		}
		if b, err := os.ReadFile(p.statePath("detector-" + d.Name())); err == nil {
			if err := s.Load(b); err != nil {
				p.log.Warn("restoring detector state; starting fresh", "detector", d.Name(), "err", err)
			}
		}
	}
}

func (p *Pipeline) saveState() {
	write := func(name string, b []byte, err error) {
		if err != nil {
			p.log.Warn("saving state", "name", name, "err", err)
			return
		}
		if err := writeAtomic(p.statePath(name), b); err != nil {
			p.log.Warn("saving state", "name", name, "err", err)
		}
	}
	b, err := p.miner.Snapshot()
	write("miner", b, err)
	if p.activity != nil {
		b, err := p.activity.Save()
		write("activity", b, err)
	}
	if p.risk != nil {
		b, err := p.risk.Save()
		write("risk", b, err)
	}
	if p.learn != nil {
		b, err := p.learn.Save()
		write("learn", b, err)
	}
	for _, d := range p.detectors {
		if s, ok := d.(module.Stateful); ok {
			b, err := s.Save()
			write("detector-"+d.Name(), b, err)
		}
	}
}

func writeAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Stats is what `flapmon status` shows; the daemon writes it to
// <state_dir>/stats.json every minute.
type Stats struct {
	Time      time.Time       `json:"time"`
	Started   time.Time       `json:"started"`
	PID       int             `json:"pid"`
	Received  int64           `json:"received"`
	Dropped   int64           `json:"dropped"`
	Queued    int             `json:"queued"`
	Processed int64           `json:"processed"`
	Ignored   int64           `json:"ignored"` // Flapmon's own log lines, dropped
	Templates int             `json:"templates"`
	Ring      ring.Stats      `json:"ring"`
	Audit     *audit.Stats    `json:"audit,omitempty"`
	Activity  *activity.Stats `json:"activity,omitempty"`
	Export    []export.Stats  `json:"export,omitempty"`
	Learn     *learn.Stats    `json:"learn,omitempty"`
	Alerts    alert.Stats     `json:"alerts"`
	Sources   []string        `json:"sources"`
	Detectors []string        `json:"detectors"`
	Sinks     []string        `json:"sinks"`
}

func (p *Pipeline) Stats() Stats {
	s := Stats{
		Time: time.Now(), Started: p.started, PID: os.Getpid(),
		Received: p.in.Received(), Dropped: p.in.Dropped(), Queued: len(p.in.C), Processed: p.processed.Load(),
		Ignored:   p.ignored.Load(),
		Templates: p.miner.Len(), Ring: p.ring.Stats(), Alerts: p.alerts.Stats(), Sinks: p.sinks.Names(),
	}
	if p.audit != nil {
		a := p.audit.Stats()
		s.Audit = &a
	}
	if p.activity != nil {
		a := p.activity.Stats()
		s.Activity = &a
	}
	s.Export = p.export.Stats()
	s.Learn = p.learn.Stats()
	for _, src := range p.srcs {
		s.Sources = append(s.Sources, src.Name())
	}
	for _, d := range p.detectors {
		s.Detectors = append(s.Detectors, d.Name())
	}
	return s
}

// RiskFile is what `flapmon risk` shows; the daemon writes it to
// <state_dir>/risk.json with the stats.
type RiskFile struct {
	Time   time.Time          `json:"time"`
	Levels map[string]float64 `json:"levels"`
	Users  []risk.Report      `json:"users"`
}

// Risk is each user's standing now.
func (p *Pipeline) Risk(hours int) []risk.Report { return p.risk.Reports(p.clock, hours) }

func (p *Pipeline) writeStats() {
	b, _ := json.MarshalIndent(p.Stats(), "", "  ")
	if err := writeAtomic(filepath.Join(p.cfg.StateDir, "stats.json"), b); err != nil {
		p.log.Warn("writing stats", "err", err)
	}
	if p.risk != nil {
		b, _ := json.MarshalIndent(RiskFile{Time: time.Now(), Levels: p.risk.Levels(), Users: p.risk.Reports(time.Now(), 48)}, "", "  ")
		if err := writeAtomic(filepath.Join(p.cfg.StateDir, "risk.json"), b); err != nil {
			p.log.Warn("writing risk", "err", err)
		}
	}
}

func (p *Pipeline) logStats() {
	s := p.Stats()
	p.log.Info("stats", "received", s.Received, "dropped", s.Dropped, "processed", s.Processed,
		"templates", s.Templates, "ring_events", s.Ring.Events, "ring_bytes", s.Ring.Bytes,
		"findings", s.Alerts.Findings, "alerts_created", s.Alerts.Created, "alerts_updated", s.Alerts.Updated)
}

// Close releases the stores.
func (p *Pipeline) Close() error {
	if p.learn != nil {
		p.learn.Close()
	}
	return p.store.Close()
}
