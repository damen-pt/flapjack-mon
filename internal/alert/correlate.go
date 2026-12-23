package alert

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

// IncidentConfig groups alerts that look related into incidents: the same
// rule firing on many nodes, or alerts sharing a Slurm job or a switch
// within a window. Related alerts waiting for review together are reviewed
// once.
type IncidentConfig struct {
	Window units.Duration `json:"window,omitempty"` // default 10m
	// Keys that make two alerts of the same kind related:
	//   rule       the same rule, trend or sequence (not template.* detectors)
	//   detector   the same detector, whatever it is
	//   node       the same node
	//   labels.X   the same value of label X (job, switch, rack, …)
	// Default: rule, labels.job, labels.switch.
	Keys        []string `json:"keys,omitempty"`
	GroupReview int      `json:"group_review,omitempty"` // most alerts one review covers (default 20; 1 turns grouping off)
	Disabled    bool     `json:"disabled,omitempty"`
}

func (c *IncidentConfig) defaults() {
	if c.Window <= 0 {
		c.Window = units.Duration(10 * time.Minute)
	}
	if len(c.Keys) == 0 {
		c.Keys = []string{"rule", "labels.job", "labels.switch"}
	}
	if c.GroupReview <= 0 {
		c.GroupReview = 20
	}
}

type corrEntry struct {
	incident string
	last     time.Time
}

type correlator struct {
	cfg  IncidentConfig
	mu   sync.Mutex
	keys map[string]*corrEntry
}

func newCorrelator(cfg IncidentConfig) *correlator {
	cfg.defaults()
	return &correlator{cfg: cfg, keys: map[string]*corrEntry{}}
}

func (c *correlator) keyValues(f event.Finding) []string {
	var out []string
	for _, k := range c.cfg.Keys {
		var v string
		switch {
		case k == "rule":
			if !strings.HasPrefix(f.Detector, "template.") {
				v = f.Detector
			}
		case k == "detector":
			v = f.Detector
		case k == "node":
			if len(f.Nodes) > 0 {
				v = f.Nodes[0]
			}
		case strings.HasPrefix(k, "labels."):
			v = f.Labels[strings.TrimPrefix(k, "labels.")]
		}
		if v != "" {
			out = append(out, string(f.Kind)+"|"+k+"|"+v)
		}
	}
	return out
}

// lookup returns the incident an alert for f belongs to, or "".
func (c *correlator) lookup(f event.Finding) string {
	if c.cfg.Disabled {
		return ""
	}
	window := c.cfg.Window.D()
	for _, k := range c.keyValues(f) {
		if e := c.keys[k]; e != nil {
			if d := f.Time.Sub(e.last); d <= window && d >= -window {
				return e.incident
			}
		}
	}
	return ""
}

// register records that f's alert is part of incident.
func (c *correlator) register(f event.Finding, incident string) {
	if c.cfg.Disabled || incident == "" {
		return
	}
	for _, k := range c.keyValues(f) {
		e := c.keys[k]
		if e == nil {
			e = &corrEntry{}
			c.keys[k] = e
		}
		e.incident = incident
		if f.Time.After(e.last) {
			e.last = f.Time
		}
	}
	if len(c.keys) > 20000 {
		cutoff := f.Time.Add(-c.cfg.Window.D())
		for k, e := range c.keys {
			if e.last.Before(cutoff) {
				delete(c.keys, k)
			}
		}
	}
}

// combine turns a group of related findings into one for a single review.
func combine(jobs []job) (event.Finding, []event.Event) {
	f := jobs[0].f
	f.Nodes = slices.Clone(f.Nodes)
	f.Evidence = slices.Clone(f.Evidence[:min(len(f.Evidence), 3)])
	context := slices.Clone(jobs[0].context)
	var summaries []string
	for _, j := range jobs[1:] {
		f.Count += max(j.f.Count, 1)
		f.Severity = max(f.Severity, j.f.Severity)
		for _, n := range j.f.Nodes {
			if !slices.Contains(f.Nodes, n) && len(f.Nodes) < 100 {
				f.Nodes = append(f.Nodes, n)
			}
		}
		if len(f.Evidence) < 10 && len(j.f.Evidence) > 0 {
			f.Evidence = append(f.Evidence, j.f.Evidence[0])
		}
		if len(context) < 40 {
			context = append(context, j.context[:min(len(j.context), 5)]...)
		}
		if len(summaries) < 4 && j.f.Summary != jobs[0].f.Summary {
			summaries = append(summaries, j.f.Summary)
		}
	}
	f.Summary = fmt.Sprintf("%d related alerts: %s", len(jobs), f.Summary)
	if len(summaries) > 0 {
		f.Summary += "; also: " + strings.Join(summaries, "; ")
	}
	slices.SortStableFunc(context, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	return f, context
}

// Runbook points the model and the admins at the site's own instructions
// for alerts from matching detectors.
type Runbook struct {
	Match string `json:"match"` // detector glob: "rule:gpu.*"
	Text  string `json:"text"`  // a URL or a short instruction
}

func runbookFor(rbs []Runbook, detector string) string {
	for _, rb := range rbs {
		if ok, _ := path.Match(rb.Match, detector); ok {
			return rb.Text
		}
	}
	return ""
}
