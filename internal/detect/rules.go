package detect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/match"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

// RuleField is set on events a rule matched.
const RuleField = "flapmon.rule"

//go:embed rules/builtin.json
var builtinRules []byte

// Rule is one known-bad pattern. Rules are data: drop a JSON file with a
// list of them into the rules directory to add or override (by name).
type Rule struct {
	Name        string            `json:"name"`
	Kind        event.Kind        `json:"kind"`
	Severity    event.Level       `json:"severity"`
	Description string            `json:"description,omitempty"`
	App         string            `json:"app,omitempty"`          // regex on the app name
	Match       string            `json:"match"`                  // regex on the message; named groups become fields
	Not         string            `json:"not,omitempty"`          // regex; matching messages are skipped
	Where       map[string]string `json:"where,omitempty"`        // field path → regex, all must match
	MaxSeverity string            `json:"max_severity,omitempty"` // only events at least this severe ("err")
	Threshold   *Threshold        `json:"threshold,omitempty"`
	Summary     string            `json:"summary,omitempty"` // "{{field}}" placeholders; also {{node}}, {{count}}, {{window}}
	Disabled    bool              `json:"disabled,omitempty"`

	m     matcher
	where map[string]*match.Pattern
}

// Threshold fires the rule only after Count matches within Window, counted
// separately for each combination of GroupBy fields.
type Threshold struct {
	Count   int            `json:"count"`
	Window  units.Duration `json:"window"`
	GroupBy []string       `json:"group_by,omitempty"`
}

func (r *Rule) compile() error {
	var err error
	if r.Name == "" {
		return fmt.Errorf("rule without a name")
	}
	if r.m, err = newMatcher("rule "+r.Name, r.App, r.Match, r.Not); err != nil {
		return err
	}
	r.where = map[string]*match.Pattern{}
	for k, v := range r.Where {
		if r.where[k], err = match.Compile(v); err != nil {
			return fmt.Errorf("rule %s: where %s: %w", r.Name, k, err)
		}
	}
	if r.Kind == "" {
		r.Kind = event.Anomaly
	}
	if r.Severity == event.Unknown {
		r.Severity = event.Medium
	}
	if r.Threshold != nil && (r.Threshold.Count < 1 || r.Threshold.Window <= 0) {
		return fmt.Errorf("rule %s: threshold needs count ≥ 1 and a window", r.Name)
	}
	return nil
}

type rulesDetector struct {
	Dir     string   `json:"dir"`     // extra rule files (*.json), each a list of rules
	Builtin *bool    `json:"builtin"` // include the built-in rules (default true)
	Disable []string `json:"disable"` // rule names to turn off

	rules []*Rule
	mu    sync.Mutex
	state map[string]*groupState // rule name + group key
}

type groupState struct {
	times    []time.Time
	nodes    []string
	evidence []event.Event
}

func newRules(raw json.RawMessage, env module.Env) (module.Detector, error) {
	d := &rulesDetector{}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	byName := map[string]*Rule{}
	var order []string
	add := func(src string, b []byte) error {
		var list []*Rule
		if err := json.Unmarshal(b, &list); err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
		for _, r := range list {
			if _, ok := byName[r.Name]; !ok {
				order = append(order, r.Name)
			}
			byName[r.Name] = r
		}
		return nil
	}
	if d.Builtin == nil || *d.Builtin {
		if err := add("built-in rules", builtinRules); err != nil {
			return nil, err
		}
	}
	if d.Dir != "" {
		dir := d.Dir
		if !filepath.IsAbs(dir) && env.ConfigDir != "" {
			dir = filepath.Join(env.ConfigDir, dir)
		}
		files, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err != nil {
			return nil, err
		}
		slices.Sort(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if err := add(f, b); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range order {
		r := byName[name]
		if r.Disabled || slices.Contains(d.Disable, name) {
			continue
		}
		if err := r.compile(); err != nil {
			return nil, err
		}
		d.rules = append(d.rules, r)
	}
	d.state = map[string]*groupState{}
	return d, nil
}

// LoadRules returns the built-in rules, for `flapmon rules`.
func BuiltinRules() ([]Rule, error) {
	var list []Rule
	err := json.Unmarshal(builtinRules, &list)
	return list, err
}

func (d *rulesDetector) Name() string { return "rules" }

func (d *rulesDetector) Observe(e *event.Event, emit func(event.Finding)) {
	for _, r := range d.rules {
		if r.MaxSeverity != "" && event.SeverityRank(e.Severity) > event.SeverityRank(r.MaxSeverity) {
			continue
		}
		fields, ok := r.m.match(e)
		if !ok {
			continue
		}
		for name, v := range fields {
			e.SetField(name, v)
		}
		ok = true
		for k, re := range r.where {
			if !re.MatchString(e.Get(k)) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		// Later detectors (template.new) skip lines a rule already covers.
		e.SetField(RuleField, r.Name)
		d.hit(r, e, emit)
	}
}

func (d *rulesDetector) hit(r *Rule, e *event.Event, emit func(event.Finding)) {
	var groupVals []string
	if r.Threshold != nil {
		for _, g := range r.Threshold.GroupBy {
			groupVals = append(groupVals, e.Get(g))
		}
	}
	fp := "rule|" + r.Name
	if len(groupVals) > 0 {
		fp += "|" + strings.Join(groupVals, "|")
	}
	if r.Threshold == nil {
		emit(d.finding(r, fp, e, []string{e.Node}, []event.Event{*e}, 1))
		return
	}
	d.mu.Lock()
	s := d.state[fp]
	if s == nil {
		s = &groupState{}
		d.state[fp] = s
	}
	cutoff := e.Received.Add(-r.Threshold.Window.D())
	keep := 0
	for keep < len(s.times) && s.times[keep].Before(cutoff) {
		keep++
	}
	s.times = append(s.times[keep:], e.Received)
	if !slices.Contains(s.nodes, e.Node) && len(s.nodes) < 64 {
		s.nodes = append(s.nodes, e.Node)
	}
	if len(s.evidence) < 10 {
		s.evidence = append(s.evidence, *e)
	} else {
		s.evidence[len(s.evidence)-1] = *e
	}
	fire := len(s.times) >= r.Threshold.Count
	var nodes []string
	var evidence []event.Event
	count := len(s.times)
	if fire {
		nodes, evidence = s.nodes, s.evidence
		delete(d.state, fp)
	}
	if len(d.state) > 100000 { // a flood of distinct groups; start over rather than grow
		clear(d.state)
	}
	d.mu.Unlock()
	if fire {
		emit(d.finding(r, fp, e, nodes, evidence, count))
	}
}

func (d *rulesDetector) finding(r *Rule, fp string, e *event.Event, nodes []string, evidence []event.Event, count int) event.Finding {
	summary := r.Summary
	if summary == "" {
		summary = r.Description
	}
	if summary == "" {
		summary = r.Name + ": " + clip(e.Message, 200)
	}
	summary = expand(summary, func(key string) string {
		switch key {
		case "count":
			return strconv.Itoa(count)
		case "window":
			if r.Threshold != nil {
				return r.Threshold.Window.String()
			}
			return ""
		case "nodes":
			return strings.Join(nodes, ",")
		}
		return e.Get(key)
	})
	return event.Finding{
		Time:        e.Time,
		Kind:        r.Kind,
		Detector:    "rule:" + r.Name,
		Fingerprint: fp,
		Severity:    r.Severity,
		Score:       1,
		Nodes:       slices.Clone(nodes),
		Summary:     summary,
		Labels:      e.Labels,
		Evidence:    slices.Clone(evidence),
	}
}
