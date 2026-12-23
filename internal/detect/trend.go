package detect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

//go:embed rules/trends.json
var builtinTrends []byte

// Trend counts matching lines per node in buckets and fires when the count
// keeps rising: hardware that's getting worse (corrected ECC errors, GPU
// row remaps, SMART sectors, link errors) before it fails a job.
type Trend struct {
	Name        string      `json:"name"`
	Kind        event.Kind  `json:"kind,omitempty"`
	Severity    event.Level `json:"severity,omitempty"`
	Description string      `json:"description,omitempty"`
	App         string      `json:"app,omitempty"`
	Match       string      `json:"match"`
	Summary     string      `json:"summary,omitempty"` // {{node}}, {{counts}}, {{bucket}}
	Disabled    bool        `json:"disabled,omitempty"`

	m matcher
}

type trendDetector struct {
	Bucket   units.Duration `json:"bucket,omitempty"`    // default 1h
	Rising   int            `json:"rising,omitempty"`    // consecutive rising buckets (default 3)
	MinCount int            `json:"min_count,omitempty"` // the latest bucket must have at least this many (default 3)
	Builtin  *bool          `json:"builtin,omitempty"`   // include the built-in trends (default true)
	Trends   []Trend        `json:"trends,omitempty"`    // extra trends, or overrides by name
	Disable  []string       `json:"disable,omitempty"`

	trends []*Trend
	mu     sync.Mutex
	series map[string]*trendSeries // trend|node
}

type trendSeries struct {
	trend  *Trend
	node   string
	start  time.Time // current bucket
	count  int
	hist   []int // closed buckets, oldest first
	sample event.Event
}

func init() { module.Detectors.Register("trend", newTrend) }

func newTrend(raw json.RawMessage, _ module.Env) (module.Detector, error) {
	d := &trendDetector{Bucket: units.Duration(time.Hour), Rising: 3, MinCount: 3}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	if d.Bucket <= 0 || d.Rising < 2 {
		return nil, fmt.Errorf("trend: bucket must be positive and rising at least 2")
	}
	var all []Trend
	if d.Builtin == nil || *d.Builtin {
		if err := json.Unmarshal(builtinTrends, &all); err != nil {
			return nil, err
		}
	}
	for _, t := range d.Trends {
		if i := slices.IndexFunc(all, func(x Trend) bool { return x.Name == t.Name }); i >= 0 {
			all[i] = t
		} else {
			all = append(all, t)
		}
	}
	for _, t := range all {
		if t.Disabled || slices.Contains(d.Disable, t.Name) {
			continue
		}
		var err error
		if t.m, err = newMatcher("trend "+t.Name, t.App, t.Match, ""); err != nil {
			return nil, err
		}
		if t.Kind == "" {
			t.Kind = event.Anomaly
		}
		if t.Severity == event.Unknown {
			t.Severity = event.Medium
		}
		d.trends = append(d.trends, &t)
	}
	d.series = map[string]*trendSeries{}
	return d, nil
}

func (d *trendDetector) Name() string { return "trend" }

func (d *trendDetector) Observe(e *event.Event, emit func(event.Finding)) {
	for _, t := range d.trends {
		if !t.m.matches(e) {
			continue
		}
		d.mu.Lock()
		k := t.Name + "|" + e.Node
		s := d.series[k]
		if s == nil {
			s = &trendSeries{trend: t, node: e.Node, start: e.Received.Truncate(d.Bucket.D())}
			d.series[k] = s
		}
		f := d.roll(s, e.Received)
		s.count++
		s.sample = *e
		d.mu.Unlock()
		if f != nil {
			emit(*f)
		}
	}
}

func (d *trendDetector) Tick(now time.Time, emit func(event.Finding)) {
	var out []event.Finding
	d.mu.Lock()
	for k, s := range d.series {
		if f := d.roll(s, now); f != nil {
			out = append(out, *f)
		}
		// Forget series that have been quiet for the whole history.
		if s.count == 0 && !slices.ContainsFunc(s.hist, func(n int) bool { return n > 0 }) {
			delete(d.series, k)
		}
	}
	d.mu.Unlock()
	for _, f := range out {
		emit(f)
	}
}

// roll closes buckets up to now and returns a finding if the closed
// buckets show a rise.
func (d *trendDetector) roll(s *trendSeries, now time.Time) *event.Finding {
	b := d.Bucket.D()
	var fire *event.Finding
	for !now.Before(s.start.Add(b)) {
		s.hist = append(s.hist, s.count)
		if len(s.hist) > d.Rising+2 {
			s.hist = s.hist[len(s.hist)-(d.Rising+2):]
		}
		s.count = 0
		s.start = s.start.Add(b)
		if d.rising(s.hist) {
			fire = d.finding(s)
		}
		if now.Sub(s.start) > time.Duration(d.Rising+2)*b {
			// A long gap: skip ahead with empty buckets.
			s.hist = nil
			s.start = now.Truncate(b)
		}
	}
	return fire
}

func (d *trendDetector) rising(h []int) bool {
	if len(h) < d.Rising || h[len(h)-1] < d.MinCount {
		return false
	}
	last := h[len(h)-d.Rising:]
	for i := 1; i < len(last); i++ {
		if last[i] <= last[i-1] {
			return false
		}
	}
	return true
}

func (d *trendDetector) finding(s *trendSeries) *event.Finding {
	t := s.trend
	var counts []string
	for _, n := range s.hist[max(0, len(s.hist)-d.Rising):] {
		counts = append(counts, strconv.Itoa(n))
	}
	summary := t.Summary
	if summary == "" {
		summary = t.Name + " rising on {{node}}: {{counts}} per {{bucket}}"
	}
	summary = strings.NewReplacer("{{node}}", s.node, "{{counts}}", strings.Join(counts, ", "), "{{bucket}}", d.Bucket.String()).Replace(summary)
	return &event.Finding{
		Time: s.sample.Time, Kind: t.Kind, Detector: "trend:" + t.Name, Fingerprint: "trend|" + t.Name + "|" + s.node,
		Severity: t.Severity, Score: 1, Count: 1, Nodes: []string{s.node}, Summary: summary,
		Labels: s.sample.Labels, Evidence: []event.Event{s.sample},
	}
}
