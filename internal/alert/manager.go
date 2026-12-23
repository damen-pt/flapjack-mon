// Package alert turns findings into stored alerts: it coalesces bursts of
// the same finding, applies mutes, folds repeats into the existing alert,
// gathers ring context and asks triage for a verdict on new ones.
package alert

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/ring"
	"github.com/damen-pt/flapmon/internal/triage"
)

// Reviewer is the triage stage; *triage.Pool implements it.
type Reviewer interface {
	ReviewWith(ctx context.Context, f event.Finding, context []event.Event, ex triage.Extras) (*event.Verdict, error)
	Slots() int
	ContextConfig() triage.ContextConfig
	HistoryLimit() int
	Shadow(ctx context.Context, f event.Finding, context []event.Event, ex triage.Extras) []event.ShadowVerdict
	ShadowSample() float64
}

// Annotator adds labels to a finding before it's stored (Slurm jobs).
type Annotator interface {
	Annotate(f *event.Finding)
}

type Config struct {
	Coalesce time.Duration // fold repeats of a fingerprint for this long (default 10s)
	Queue    int           // findings waiting for a worker (default 10000)
	Workers  int           // finding workers (default 2; with StoreFirst off, triage slots + 1)
	Block    bool          // wait for queue room instead of dropping (replay)
	// StoreFirst stores a new alert at once, with the detector's severity
	// and review "pending", and attaches the model's verdict when it lands.
	// Off, an alert is stored only once reviewed.
	StoreFirst  bool
	ReviewQueue int // alerts waiting for the model (default 10000)
	Incidents   IncidentConfig
	Runbooks    []Runbook
	Annotate    Annotator
	// Baseline says what is known about the finding's nodes: whether they
	// were booting, how usual the message is, the admins' notes.
	Baseline func(event.Finding) string
}

type Stats struct {
	Findings  int64 `json:"findings"`
	Coalesced int64 `json:"coalesced"`
	Dropped   int64 `json:"dropped"`
	Created   int64 `json:"created"`
	Updated   int64 `json:"updated"`
	Muted     int64 `json:"muted"`
	Reviewed  int64 `json:"reviewed"`
	TriageErr int64 `json:"triage_errors"`
	Pending   int   `json:"review_queue"`
	Grouped   int64 `json:"grouped"`  // alerts reviewed as part of a group
	Skipped   int64 `json:"skipped"`  // not reviewed: the review queue was full
	Shadowed  int64 `json:"shadowed"` // alerts candidate models also answered
}

type pending struct {
	until time.Time
	agg   *event.Finding // repeats folded together since the first was sent
}

type Manager struct {
	cfg    Config
	store  alertstore.Store
	triage Reviewer // may be nil
	ring   *ring.Ring
	log    *slog.Logger
	corr   *correlator
	queue  *reviewQueue
	tools  triage.Tools

	work      chan event.Finding
	mu        sync.Mutex
	pend      map[string]*pending
	inflight  map[string]chan struct{}
	lateTried map[string]bool // alert ids given a late review
	mutes     atomic.Pointer[[]alertstore.Mute]
	wg        sync.WaitGroup
	reviewWG  sync.WaitGroup
	stopped   chan struct{}
	ticker    chan struct{} // closed when the background goroutine exits
	sendMu    sync.RWMutex
	closed    bool

	findings, coalesced, dropped, created, updated, muted, reviewed, triageErr atomic.Int64
	grouped, skipped, shadowed                                                 atomic.Int64
}

func NewManager(cfg Config, store alertstore.Store, rv Reviewer, rg *ring.Ring, log *slog.Logger) *Manager {
	if cfg.Coalesce <= 0 {
		cfg.Coalesce = 10 * time.Second
	}
	if cfg.Queue <= 0 {
		cfg.Queue = 10000
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 2
		if rv != nil && !cfg.StoreFirst {
			cfg.Workers = rv.Slots() + 1
		}
	}
	if cfg.ReviewQueue <= 0 {
		cfg.ReviewQueue = 10000
	}
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{
		cfg: cfg, store: store, triage: rv, ring: rg, log: log,
		corr: newCorrelator(cfg.Incidents), queue: newReviewQueue(cfg.ReviewQueue),
		work: make(chan event.Finding, cfg.Queue), pend: map[string]*pending{},
		inflight: map[string]chan struct{}{}, lateTried: map[string]bool{}, stopped: make(chan struct{}), ticker: make(chan struct{}),
	}
	m.mutes.Store(&[]alertstore.Mute{})
	if rg != nil {
		m.tools = lookups{ring: rg, store: store}
	}
	return m
}

// Start runs the workers and background refreshes until Stop.
func (m *Manager) Start(ctx context.Context) {
	m.refreshMutes(ctx)
	if m.triage != nil {
		m.requeue(ctx)
		for range max(m.triage.Slots(), 1) {
			m.reviewWG.Go(func() {
				for {
					jobs := m.queue.pop(m.corr.cfg.GroupReview)
					if jobs == nil {
						return
					}
					m.review(ctx, jobs)
				}
			})
		}
	}
	for range m.cfg.Workers {
		m.wg.Go(func() {
			for f := range m.work {
				m.process(ctx, f)
			}
		})
	}
	go func() {
		defer close(m.ticker)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		n := 0
		for {
			select {
			case <-m.stopped:
				return
			case now := <-t.C:
				m.flush(now, false)
				if n++; n%5 == 0 {
					m.refreshMutes(ctx)
				}
			}
		}
	}()
}

// Stop sends any folded repeats, waits for queued findings to be stored and
// stops the workers. Findings submitted after Stop are dropped.
func (m *Manager) Stop() {
	close(m.stopped)
	<-m.ticker
	m.flush(time.Now(), true)
	m.sendMu.Lock()
	m.closed = true
	close(m.work)
	m.sendMu.Unlock()
	m.wg.Wait()
	m.queue.close()
	m.reviewWG.Wait()
}

func (m *Manager) refreshMutes(ctx context.Context) {
	mutes, err := m.store.Mutes(ctx, false)
	if err != nil {
		m.log.Warn("loading mutes", "err", err)
		return
	}
	m.mutes.Store(&mutes)
}

// Submit accepts a finding from a detector. The first of a fingerprint goes
// straight to a worker; repeats within the coalesce window are folded and
// sent once when the window ends. Safe from any goroutine.
func (m *Manager) Submit(f event.Finding) {
	m.findings.Add(1)
	if f.Count == 0 {
		f.Count = 1
	}
	now := time.Now()
	m.mu.Lock()
	p := m.pend[f.Fingerprint]
	if p == nil {
		m.pend[f.Fingerprint] = &pending{until: now.Add(m.cfg.Coalesce)}
		m.mu.Unlock()
		m.enqueue(f)
		return
	}
	m.coalesced.Add(1)
	if p.agg == nil {
		cp := f
		cp.Nodes = slices.Clone(f.Nodes)
		cp.Evidence = slices.Clone(f.Evidence)
		p.agg = &cp
	} else {
		merge(p.agg, f)
	}
	m.mu.Unlock()
}

func merge(dst *event.Finding, f event.Finding) {
	dst.Count += f.Count
	if f.Time.After(dst.Time) {
		dst.Time = f.Time
	}
	if f.Severity > dst.Severity {
		dst.Severity = f.Severity
	}
	for _, n := range f.Nodes {
		if !slices.Contains(dst.Nodes, n) && len(dst.Nodes) < 1000 {
			dst.Nodes = append(dst.Nodes, n)
			if len(dst.Evidence) < 10 && len(f.Evidence) > 0 {
				dst.Evidence = append(dst.Evidence, f.Evidence[0])
			}
		}
	}
}

func (m *Manager) flush(now time.Time, all bool) {
	var out []event.Finding
	m.mu.Lock()
	for fp, p := range m.pend {
		if !all && now.Before(p.until) {
			continue
		}
		if p.agg != nil {
			out = append(out, *p.agg)
		}
		delete(m.pend, fp)
	}
	m.mu.Unlock()
	for _, f := range out {
		m.enqueue(f)
	}
}

func (m *Manager) enqueue(f event.Finding) {
	m.sendMu.RLock()
	defer m.sendMu.RUnlock()
	if m.closed {
		return
	}
	if m.cfg.Block {
		m.work <- f
		return
	}
	select {
	case m.work <- f:
	default:
		if m.dropped.Add(1)%1000 == 1 {
			m.log.Warn("finding queue full; dropping findings", "dropped", m.dropped.Load())
		}
	}
}

func (m *Manager) isMuted(f event.Finding) bool {
	for _, mu := range *m.mutes.Load() {
		if mu.Active(time.Now()) && mu.Matches(f) {
			return true
		}
	}
	return false
}

func (m *Manager) process(ctx context.Context, f event.Finding) {
	// One worker per fingerprint at a time, so two copies of a new finding
	// don't both get triaged and stored as two alerts.
	for {
		m.mu.Lock()
		ch, busy := m.inflight[f.Fingerprint]
		if !busy {
			ch = make(chan struct{})
			m.inflight[f.Fingerprint] = ch
			m.mu.Unlock()
			break
		}
		m.mu.Unlock()
		<-ch
	}
	defer func() {
		m.mu.Lock()
		close(m.inflight[f.Fingerprint])
		delete(m.inflight, f.Fingerprint)
		m.mu.Unlock()
	}()

	muted := m.isMuted(f)
	if muted {
		m.muted.Add(1)
	}
	if a, found, err := m.store.Touch(ctx, f, muted); err != nil {
		m.log.Error("storing finding", "fingerprint", f.Fingerprint, "err", err)
		return
	} else if found {
		m.updated.Add(1)
		m.lateReview(ctx, a, f, muted)
		return
	}
	if m.cfg.Annotate != nil {
		m.cfg.Annotate.Annotate(&f)
	}
	var context []event.Event
	if !muted {
		context = m.gather(f)
	}
	n := alertstore.NewAlert{Finding: f, Context: context, State: event.Open, Runbook: runbookFor(m.cfg.Runbooks, f.Detector)}
	if muted {
		n.State = event.Muted
	}
	review := m.triage != nil && !muted
	if review && !m.cfg.StoreFirst {
		// Review first, then store: one complete "opened" entry.
		j := job{f: f, context: context, runbook: n.Runbook}
		v, err := m.triage.ReviewWith(ctx, f, context, m.extras(ctx, j))
		n.Verdict, n.Review = m.counted(f, v, err)
	} else if review {
		n.Review = event.ReviewPending
	}
	// Incidents: hold the correlator while storing, so two related alerts
	// arriving together can't both start an incident.
	m.corr.mu.Lock()
	n.Incident = m.corr.lookup(f)
	a, err := m.store.CreateWith(ctx, n)
	if err == nil {
		m.corr.register(f, a.Incident)
	}
	m.corr.mu.Unlock()
	if err != nil {
		m.log.Error("creating alert", "fingerprint", f.Fingerprint, "err", err)
		return
	}
	m.created.Add(1)
	if !muted {
		m.log.Info("alert", "id", a.ID, "severity", a.Severity.String(), "detector", a.Detector, "incident", a.Incident, "summary", a.Summary)
	}
	if n.Review == event.ReviewPending {
		m.queueReview(ctx, job{id: a.ID, f: f, context: context, runbook: n.Runbook, incident: a.Incident})
	}
}

// counted records a review's outcome in the stats and returns the verdict
// and review state to store.
func (m *Manager) counted(f event.Finding, v *event.Verdict, err error) (*event.Verdict, string) {
	if err != nil {
		m.triageErr.Add(1)
		m.log.Warn("triage failed; storing with detector severity", "detector", f.Detector, "err", err)
	}
	if v == nil {
		return nil, event.ReviewFailed
	}
	m.reviewed.Add(1)
	return v, event.ReviewDone
}

// enqueue queues an alert for review, most urgent first.
func (m *Manager) queueReview(ctx context.Context, j job) {
	j.suspect = suspicious(j.f, j.context)
	j.prio = priority(j.f, j.suspect)
	if !m.queue.push(j) {
		m.skipped.Add(1)
		if err := m.store.SetReview(ctx, j.id, event.ReviewSkipped); err != nil {
			m.log.Warn("marking review skipped", "id", j.id, "err", err)
		}
	}
}

// priority orders the review queue: suspected injection, then security,
// then severity.
func priority(f event.Finding, suspect bool) int {
	p := int(f.Severity) * 10
	if f.Kind == event.Security {
		p += 15
	}
	if suspect {
		p += 30
	}
	return p
}

// suspicious reports whether the finding's lines match an injection pattern.
func suspicious(f event.Finding, context []event.Event) bool {
	for _, es := range [][]event.Event{f.Evidence, context} {
		for _, e := range es {
			if triage.InjectionPattern(e.Message) != "" {
				return true
			}
		}
	}
	return false
}

func (m *Manager) extras(ctx context.Context, j job) triage.Extras {
	ex := triage.Extras{Runbook: j.runbook, Tools: m.tools}
	if m.cfg.Baseline != nil {
		ex.Baseline = m.cfg.Baseline(j.f)
	}
	if n := m.triage.HistoryLimit(); n > 0 {
		if h, err := m.store.Similar(ctx, j.f, j.id, n); err == nil {
			ex.History = h
		}
	}
	return ex
}

// review runs one review for a group of related alerts and stores the
// verdict on each.
func (m *Manager) review(ctx context.Context, jobs []job) {
	f, context := jobs[0].f, jobs[0].context
	if len(jobs) > 1 {
		f, context = combine(jobs)
		m.grouped.Add(int64(len(jobs)))
	}
	ex := m.extras(ctx, jobs[0])
	v, err := m.triage.ReviewWith(ctx, f, context, ex)
	v, state := m.counted(f, v, err)
	for _, j := range jobs {
		if v == nil {
			if err := m.store.SetReview(ctx, j.id, state); err != nil {
				m.log.Warn("storing review state", "id", j.id, "err", err)
			}
			continue
		}
		vv := *v
		if len(jobs) > 1 {
			vv.Group = len(jobs)
		}
		if _, err := m.store.Review(ctx, j.id, &vv, j.context); err != nil {
			m.log.Error("storing review", "id", j.id, "err", err)
		}
	}
	// Candidate models get the same input, but only when nothing is waiting.
	if v != nil && m.queue.len() == 0 && m.triage.ShadowSample() > 0 && rand.Float64() < m.triage.ShadowSample() {
		if sv := m.triage.Shadow(ctx, f, context, ex); len(sv) > 0 {
			m.shadowed.Add(1)
			if err := m.store.AddShadow(ctx, jobs[0].id, sv); err != nil {
				m.log.Warn("storing shadow verdicts", "id", jobs[0].id, "err", err)
			}
		}
	}
}

// requeue picks up alerts left pending by a previous run.
func (m *Manager) requeue(ctx context.Context) {
	as, err := m.store.Query(ctx, alertstore.Query{Review: event.ReviewPending, States: []event.State{event.Open, event.Acked}, Limit: m.cfg.ReviewQueue})
	if err != nil {
		m.log.Warn("finding pending reviews", "err", err)
		return
	}
	for _, a := range as {
		full, err := m.store.Get(ctx, a.ID)
		if err != nil || full.Finding == nil {
			continue
		}
		f := *full.Finding
		var context []event.Event
		for _, e := range full.Evidence {
			if e.Get("flapmon.role") == "context" {
				delete(e.Fields, "flapmon.role")
				context = append(context, e)
			} else {
				f.Evidence = append(f.Evidence, e)
			}
		}
		m.queueReview(ctx, job{id: a.ID, f: f, context: context, runbook: a.Runbook, incident: a.Incident})
	}
	if len(as) > 0 {
		m.log.Info("requeued pending reviews", "alerts", len(as))
	}
}

// lateReview reviews an active alert that was stored without a verdict:
// it was created while muted and the mute has ended, or the models were
// busy or down when it opened. Each alert gets one late try per process.
func (m *Manager) lateReview(ctx context.Context, a event.Alert, f event.Finding, muted bool) {
	if m.triage == nil || muted || a.Verdict != nil || a.Review == event.ReviewPending || a.State == event.Muted || a.State == event.Resolved {
		return
	}
	m.mu.Lock()
	tried := m.lateTried[a.ID]
	m.lateTried[a.ID] = true
	m.mu.Unlock()
	if tried {
		return
	}
	if err := m.store.SetReview(ctx, a.ID, event.ReviewPending); err != nil {
		m.log.Warn("marking review pending", "id", a.ID, "err", err)
	}
	m.queueReview(ctx, job{id: a.ID, f: f, context: m.gather(f), runbook: a.Runbook, incident: a.Incident})
}

// gather pulls ring lines around the finding from its first few nodes,
// preferring lines with the same template or process as the evidence.
func (m *Manager) gather(f event.Finding) []event.Event {
	if m.ring == nil {
		return nil
	}
	cc := triage.ContextConfig{Lines: 15, Window: 0, Nodes: 2}
	if m.triage != nil {
		cc = m.triage.ContextConfig()
	}
	window := cc.Window.D()
	if window <= 0 {
		window = 2 * time.Minute
	}
	templates, pids := map[string]bool{}, map[int]bool{}
	for _, e := range f.Evidence {
		templates[e.TemplateID] = true
		if e.PID != 0 {
			pids[e.PID] = true
		}
	}
	type key struct {
		node, msg string
		t         int64
	}
	seen := map[key]bool{}
	for _, e := range f.Evidence {
		seen[key{e.Node, e.Message, e.Time.UnixNano()}] = true
	}
	prefer := func(e *event.Event) bool { return templates[e.TemplateID] || (e.PID != 0 && pids[e.PID]) }
	var out []event.Event
	for i, n := range f.Nodes {
		if i == cc.Nodes {
			break
		}
		// Take a wide sample, then rank it down to the best lines.
		var cands []event.Event
		for _, e := range m.ring.Around(n, f.Time, window, 8*cc.Lines+len(f.Evidence), prefer) {
			if !seen[key{e.Node, e.Message, e.Time.UnixNano()}] {
				cands = append(cands, e)
			}
		}
		out = append(out, rankContext(cands, f, cc.Lines)...)
	}
	return out
}

func (m *Manager) Stats() Stats {
	return Stats{
		Findings: m.findings.Load(), Coalesced: m.coalesced.Load(), Dropped: m.dropped.Load(),
		Created: m.created.Load(), Updated: m.updated.Load(), Muted: m.muted.Load(),
		Reviewed: m.reviewed.Load(), TriageErr: m.triageErr.Load(),
		Pending: m.queue.len(), Grouped: m.grouped.Load(), Skipped: m.skipped.Load(), Shadowed: m.shadowed.Load(),
	}
}
