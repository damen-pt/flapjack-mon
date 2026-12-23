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

//go:embed rules/sequences.json
var builtinSequences []byte

// Sequence is an ordered pattern across lines, nodes and time, tied
// together by key fields: failed logins then a success from the same
// address, or a login, sudo and a cron change by the same user. Each step's
// match names the key fields as groups.
type Sequence struct {
	Name        string         `json:"name"`
	Kind        event.Kind     `json:"kind,omitempty"`
	Severity    event.Level    `json:"severity,omitempty"`
	Description string         `json:"description,omitempty"`
	Key         []string       `json:"key"`
	Window      units.Duration `json:"window"`
	Steps       []SeqStep      `json:"steps"`
	Summary     string         `json:"summary,omitempty"` // {{field}}, {{node}}, {{nodes_count}}, {{window}}
	Disabled    bool           `json:"disabled,omitempty"`
}

type SeqStep struct {
	App           string `json:"app,omitempty"`
	Match         string `json:"match"`
	Count         int    `json:"count,omitempty"`          // matches needed (default 1)
	DistinctNodes int    `json:"distinct_nodes,omitempty"` // on at least this many nodes

	m matcher
}

type seqDetector struct {
	Builtin   *bool      `json:"builtin,omitempty"`
	Sequences []Sequence `json:"sequences,omitempty"`
	Enable    []string   `json:"enable,omitempty"` // built-in sequences that are off by default
	Disable   []string   `json:"disable,omitempty"`

	seqs  []*Sequence
	mu    sync.Mutex
	state map[string]*seqState
}

type seqState struct {
	step     int
	count    int
	nodes    []string // this step's
	all      []string // every step's
	start    time.Time
	fields   map[string]string
	evidence []event.Event
}

func init() { module.Detectors.Register("sequence", newSequence) }

func newSequence(raw json.RawMessage, _ module.Env) (module.Detector, error) {
	d := &seqDetector{}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	var all []Sequence
	if d.Builtin == nil || *d.Builtin {
		if err := json.Unmarshal(builtinSequences, &all); err != nil {
			return nil, err
		}
	}
	for _, s := range d.Sequences {
		if i := slices.IndexFunc(all, func(x Sequence) bool { return x.Name == s.Name }); i >= 0 {
			all[i] = s
		} else {
			all = append(all, s)
		}
	}
	for _, s := range all {
		if s.Disabled && !slices.Contains(d.Enable, s.Name) || slices.Contains(d.Disable, s.Name) {
			continue
		}
		if len(s.Steps) == 0 || len(s.Key) == 0 || s.Window <= 0 {
			return nil, fmt.Errorf("sequence %s needs steps, key and window", s.Name)
		}
		for i := range s.Steps {
			st := &s.Steps[i]
			var err error
			if st.m, err = newMatcher(fmt.Sprintf("sequence %s step %d", s.Name, i+1), st.App, st.Match, ""); err != nil {
				return nil, err
			}
			st.Count = max(st.Count, 1)
		}
		if s.Kind == "" {
			s.Kind = event.Security
		}
		if s.Severity == event.Unknown {
			s.Severity = event.High
		}
		d.seqs = append(d.seqs, &s)
	}
	d.state = map[string]*seqState{}
	return d, nil
}

func (d *seqDetector) Name() string { return "sequence" }

// stepFields returns the step's named groups when e matches (an empty,
// non-nil map when it has none), else nil.
func stepFields(st *SeqStep, e *event.Event) map[string]string {
	f, ok := st.m.match(e)
	if !ok {
		return nil
	}
	if f == nil {
		f = map[string]string{}
	}
	return f
}

func (d *seqDetector) Observe(e *event.Event, emit func(event.Finding)) {
	for _, s := range d.seqs {
		for si := range s.Steps {
			fields := stepFields(&s.Steps[si], e)
			if fields == nil {
				continue
			}
			var kv []string
			for _, k := range s.Key {
				kv = append(kv, fields[k])
			}
			if slices.Contains(kv, "") {
				continue
			}
			key := s.Name + "|" + strings.Join(kv, "|")
			if f := d.advance(s, si, key, fields, e); f != nil {
				emit(*f)
			}
		}
	}
}

func (d *seqDetector) advance(s *Sequence, si int, key string, fields map[string]string, e *event.Event) *event.Finding {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.state[key]
	if st != nil && e.Received.Sub(st.start) > s.Window.D() {
		delete(d.state, key)
		st = nil
	}
	if st == nil {
		if si != 0 {
			return nil
		}
		st = &seqState{start: e.Received, fields: map[string]string{}}
		d.state[key] = st
		if len(d.state) > 100000 {
			clear(d.state)
			d.state[key] = st
		}
	}
	if si != st.step {
		return nil
	}
	step := &s.Steps[si]
	st.count++
	for k, v := range fields {
		st.fields[k] = v
	}
	for _, list := range []*[]string{&st.nodes, &st.all} {
		if !slices.Contains(*list, e.Node) {
			*list = append(*list, e.Node)
		}
	}
	if len(st.evidence) < 10 {
		st.evidence = append(st.evidence, *e)
	} else {
		st.evidence[9] = *e
	}
	if st.count < step.Count || len(st.nodes) < step.DistinctNodes {
		return nil
	}
	st.step++
	st.count, st.nodes = 0, nil
	if st.step < len(s.Steps) {
		return nil
	}
	delete(d.state, key)
	summary := s.Summary
	if summary == "" {
		summary = s.Description
	}
	summary = expand(summary, func(k string) string {
		switch k {
		case "node":
			return e.Node
		case "nodes_count":
			return strconv.Itoa(len(st.all))
		case "window":
			return s.Window.String()
		}
		return st.fields[k]
	})
	fp := strings.TrimPrefix(key, s.Name+"|")
	return &event.Finding{
		Time: e.Time, Kind: s.Kind, Detector: "sequence:" + s.Name, Fingerprint: "sequence|" + s.Name + "|" + fp,
		Severity: s.Severity, Score: 1, Count: 1, Nodes: slices.Clone(st.all), Summary: summary,
		Labels: e.Labels, Evidence: st.evidence,
	}
}
