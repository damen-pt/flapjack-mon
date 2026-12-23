package detect

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

// templateRate learns each template's usual rate per bucket (an EWMA of
// mean and variance) and fires when a bucket's count jumps well past it.
type templateRate struct {
	Bucket   units.Duration `json:"bucket"`    // default 1m
	MinCount int64          `json:"min_count"` // ignore bursts smaller than this (default 50)
	Factor   float64        `json:"factor"`    // count must exceed factor × mean (default 3)
	Sigma    float64        `json:"sigma"`     // and mean + sigma × stddev (default 4)
	Warmup   int            `json:"warmup"`    // buckets of history before firing (default 10)
	Alpha    float64        `json:"alpha"`     // EWMA weight of the newest bucket (default 0.1)

	mu    sync.Mutex
	stats map[string]*rateStat
}

type rateStat struct {
	Mean float64 `json:"mean"`
	Var  float64 `json:"var"`
	N    int     `json:"n"`

	start  time.Time
	count  int64
	nodes  map[string]int64
	sample *event.Event
	Last   time.Time `json:"last"`
}

func newTemplateRate(raw json.RawMessage, _ module.Env) (module.Detector, error) {
	d := &templateRate{Bucket: units.Duration(time.Minute), MinCount: 50, Factor: 3, Sigma: 4, Warmup: 10, Alpha: 0.1}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	if d.Bucket <= 0 {
		return nil, fmt.Errorf("bucket must be positive")
	}
	d.stats = map[string]*rateStat{}
	return d, nil
}

func (d *templateRate) Name() string { return "template.rate" }

func (d *templateRate) Observe(e *event.Event, emit func(event.Finding)) {
	if e.TemplateID == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.stats[e.TemplateID]
	if s == nil {
		s = &rateStat{}
		d.stats[e.TemplateID] = s
	}
	b := e.Received.Truncate(d.Bucket.D())
	if s.start.IsZero() {
		s.start = b
	}
	if b.After(s.start) {
		d.close(e.TemplateID, s, b, emit)
	}
	s.count++
	if s.nodes == nil {
		s.nodes = map[string]int64{}
	}
	if _, ok := s.nodes[e.Node]; ok || len(s.nodes) < 256 {
		s.nodes[e.Node]++
	}
	if s.sample == nil || event.SeverityRank(e.Severity) < event.SeverityRank(s.sample.Severity) {
		cp := *e
		s.sample = &cp
	}
	s.Last = e.Received
}

// Tick closes buckets for templates that went quiet, so a burst followed by
// silence still gets evaluated, and forgets templates idle for a day.
func (d *templateRate) Tick(now time.Time, emit func(event.Finding)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := now.Truncate(d.Bucket.D())
	for id, s := range d.stats {
		if !s.start.IsZero() && b.After(s.start) {
			d.close(id, s, b, emit)
		}
		if now.Sub(s.Last) > 24*time.Hour && s.count == 0 {
			delete(d.stats, id)
		}
	}
}

// close evaluates the finished bucket, folds it and any empty buckets up to
// next into the averages, and starts the bucket at next.
func (d *templateRate) close(id string, s *rateStat, next time.Time, emit func(event.Finding)) {
	count := float64(s.count)
	if s.N >= d.Warmup && s.count >= d.MinCount &&
		count > d.Factor*s.Mean && count > s.Mean+d.Sigma*math.Sqrt(s.Var) && s.sample != nil {
		emit(d.finding(id, s))
	}
	fold := func(x float64) {
		diff := x - s.Mean
		incr := d.Alpha * diff
		s.Mean += incr
		s.Var = (1 - d.Alpha) * (s.Var + diff*incr)
		s.N++
	}
	fold(count)
	empty := int(next.Sub(s.start)/d.Bucket.D()) - 1
	for i := 0; i < empty && i < 200; i++ {
		fold(0)
	}
	s.start, s.count, s.sample = next, 0, nil
	clear(s.nodes)
}

func (d *templateRate) finding(id string, s *rateStat) event.Finding {
	nodes := slices.Collect(maps.Keys(s.nodes))
	slices.SortFunc(nodes, func(a, b string) int { return cmp.Compare(s.nodes[b], s.nodes[a]) })
	// Blame the nodes that made the burst (10%+ of it), not every node that
	// logged the usual trickle.
	var top []string
	var topCount int64
	for _, n := range nodes {
		if s.nodes[n]*10 >= s.count {
			top = append(top, n)
			topCount += s.nodes[n]
		}
	}
	if len(top) == 0 {
		top = nodes[:min(len(nodes), 5)]
	}
	if len(top) > 20 {
		top = top[:20]
	}
	sev := event.Low
	if event.SeverityRank(s.sample.Severity) <= 3 {
		sev = event.Medium
	}
	ratio := float64(s.count) / math.Max(s.Mean, 1)
	where := fmt.Sprintf("%d nodes", len(top))
	if len(top) == 1 {
		where = top[0]
	}
	if topCount > 0 && topCount < s.count {
		where += fmt.Sprintf(" (%d of them)", topCount)
	}
	nodes = top
	return event.Finding{
		Time:        s.sample.Time,
		Kind:        event.Anomaly,
		Detector:    "template.rate",
		Fingerprint: "template.rate|" + id,
		Severity:    sev,
		Score:       math.Min(1, math.Log10(ratio)/2),
		Nodes:       nodes,
		Summary: fmt.Sprintf("Burst of %s messages from %s: %d in %s (usually about %.0f): %s",
			nz(s.sample.App), where, s.count, d.Bucket, s.Mean, clip(s.sample.Template, 160)),
		Labels:   s.sample.Labels,
		Evidence: []event.Event{*s.sample},
	}
}

func nz(s string) string {
	if s == "" {
		return "(no app)"
	}
	return s
}

func (d *templateRate) Save() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return json.Marshal(d.stats)
}

func (d *templateRate) Load(b []byte) error {
	m := map[string]*rateStat{}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stats = m
	return nil
}
