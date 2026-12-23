// Package detect holds Flapmon's built-in detectors. Each registers itself
// with module.Detectors under the name used in the pipeline file.
package detect

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

func init() {
	module.Detectors.Register("template.new", newTemplateNew)
	module.Detectors.Register("template.rate", newTemplateRate)
	module.Detectors.Register("rules", newRules)
	module.Detectors.Register("exec", newExec)
}

// templateNew fires the first time a template is seen on a class of node,
// after a learning period in which everything seen is taken as normal.
// Each class learns from its own first line: a class that joins later (new
// hardware, a new node role, a new cluster feeding the same daemon) gets
// its own quiet period instead of alerting on every message it logs.
type templateNew struct {
	Learn     units.Duration `json:"learn"`      // default 1h, from the first event of each class
	Scope     string         `json:"scope"`      // event field the "class" comes from (default labels.class)
	SkipApps  []string       `json:"skip_apps"`  // apps whose new templates are ignored
	MinTokens int            `json:"min_tokens"` // ignore templates with fewer non-wildcard tokens (default 2)
	// AlsoRuleMatches fires for lines a rule already matched. Off by
	// default: the rule's alert covers them. Needs "rules" listed first.
	AlsoRuleMatches bool `json:"also_rule_matches"`

	mu      sync.Mutex
	started map[string]time.Time        // scope value → its first event
	seen    map[string]map[string]int64 // scope value → template id → first seen (unix s)
}

func newTemplateNew(raw json.RawMessage, _ module.Env) (module.Detector, error) {
	d := &templateNew{Learn: units.Duration(time.Hour), Scope: "labels.class", MinTokens: 2}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	d.seen = map[string]map[string]int64{}
	d.started = map[string]time.Time{}
	return d, nil
}

func (d *templateNew) Name() string { return "template.new" }

func (d *templateNew) Observe(e *event.Event, emit func(event.Finding)) {
	if e.TemplateID == "" || slices.Contains(d.SkipApps, e.App) {
		return
	}
	scope := e.Get(d.Scope)
	if scope == "" {
		scope = "all"
	}
	d.mu.Lock()
	if _, ok := d.started[scope]; !ok {
		d.started[scope] = e.Received
	}
	m := d.seen[scope]
	if m == nil {
		m = map[string]int64{}
		d.seen[scope] = m
	}
	_, known := m[e.TemplateID]
	if !known {
		m[e.TemplateID] = e.Received.Unix()
	}
	learning := e.Received.Sub(d.started[scope]) < d.Learn.D()
	d.mu.Unlock()
	if known || learning || significantTokens(e.Template) < d.MinTokens || (!d.AlsoRuleMatches && e.Get(RuleField) != "") {
		return
	}
	sev := event.Low
	if event.SeverityRank(e.Severity) <= 3 {
		sev = event.Medium
	}
	app := e.App
	if app == "" {
		app = "(no app)"
	}
	emit(event.Finding{
		Time:        e.Time,
		Kind:        event.Anomaly,
		Detector:    "template.new",
		Fingerprint: "template.new|" + scope + "|" + e.TemplateID,
		Severity:    sev,
		Score:       0.5,
		Nodes:       []string{e.Node},
		Summary:     fmt.Sprintf("New %s message on %s nodes: %s", app, scope, clip(e.Template, 200)),
		Labels:      e.Labels,
		Evidence:    []event.Event{*e},
	})
}

func significantTokens(t string) int {
	n := 0
	for _, tok := range strings.Fields(t) {
		if !strings.HasPrefix(tok, "<") || !strings.HasSuffix(tok, ">") {
			n++
		}
	}
	return n
}

type templateNewState struct {
	Started  time.Time                   `json:"started,omitempty"` // before per-class learning: one start for all
	Starteds map[string]time.Time        `json:"started_by_scope"`
	Seen     map[string]map[string]int64 `json:"seen"`
}

func (d *templateNew) Save() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return json.Marshal(templateNewState{Starteds: d.started, Seen: d.seen})
}

func (d *templateNew) Load(b []byte) error {
	var s templateNewState
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if s.Starteds != nil {
		d.started = s.Starteds
	}
	if s.Seen != nil {
		d.seen = s.Seen
	}
	// State from before per-class learning kept one start for all. Each
	// class's start is its earliest first-seen template, which the state
	// has, so a class that joined late still gets its quiet period.
	for scope, m := range d.seen {
		if _, ok := d.started[scope]; ok || len(m) == 0 {
			continue
		}
		first := int64(-1)
		for _, at := range m {
			if first < 0 || at < first {
				first = at
			}
		}
		d.started[scope] = time.Unix(first, 0)
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
