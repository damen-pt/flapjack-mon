package detect

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

func init() { module.Detectors.Register("peer.outlier", newPeerOutlier) }

// peerOutlier compares each node with the other nodes of its class. Nodes of
// one class run the same image and the same jobs, so they log the same
// kinds of message. It flags:
//
//   - rare: a message only one node (or a few: max_share of the class) logged
//     in the last window, and that few nodes of the class have logged over
//     the baseline. A message that rotates between nodes (one job's nodes at
//     a time) has many past senders and isn't flagged.
//   - missing (opt-in): a node that has stopped logging a message nearly all
//     of its active peers log every window: a stopped daemon, a broken
//     cron, a mount that isn't there.
//
// It works on template ids, so it costs a few map updates per line, and it
// evaluates every "every" (default 5m) on the pipeline clock.
type peerOutlier struct {
	GroupBy      string         `json:"group_by"`      // event field that names the class (default labels.class; nodes without it form "all")
	Window       units.Duration `json:"window"`        // peers are compared over this (default 1h)
	Every        units.Duration `json:"every"`         // evaluation interval (default 5m)
	Baseline     units.Duration `json:"baseline"`      // who has logged a message before (default 7d)
	Learn        units.Duration `json:"learn"`         // quiet period after the first event (default 6h)
	MinPeers     int            `json:"min_peers"`     // active nodes a class needs to be compared (default 8)
	MaxShare     float64        `json:"max_share"`     // rare: at most this share of active nodes logged it (default 0.05, at least 1 node)
	BaseShare    float64        `json:"base_share"`    // rare: and at most this share of the class over the baseline (default 0.1)
	Refire       units.Duration `json:"refire"`        // a node and message reported again only after this (default 24h)
	Missing      bool           `json:"missing"`       // also flag nodes that stopped logging what their peers log
	MissingShare float64        `json:"missing_share"` // missing: share of active peers that must log it (default 0.95)
	SkipApps     []string       `json:"skip_apps"`
	MinTokens    int            `json:"min_tokens"` // ignore templates with fewer non-wildcard tokens (default 2)
	// AlsoRuleMatches counts lines a rule already matched. Off by default:
	// the rule's alert covers them. Needs "rules" listed first.
	AlsoRuleMatches bool `json:"also_rule_matches"`

	mu        sync.Mutex
	started   time.Time
	latest    time.Time // newest event time seen
	nextEval  time.Time
	lastPrune time.Time
	groups    map[string]*peerGroup
	reported  map[string]int64 // kind|group|template|node → unix time reported
}

type peerGroup struct {
	Nodes     map[string]*peerNode `json:"nodes"`
	Templates map[string]*peerTmpl `json:"templates"`

	// Rare candidates since the last evaluation: template → node → sample.
	recent map[string]map[string]*event.Event
}

type peerNode struct {
	Since int64 `json:"since"` // start of its current run of activity (gaps shorter than the window don't break it)
	Last  int64 `json:"last"`
}

type peerTmpl struct {
	App      string           `json:"app,omitempty"`
	Template string           `json:"template"`
	Seen     map[string]int64 `json:"seen"`             // node → last logged it
	Common   int64            `json:"common,omitempty"` // missing: logged by nearly all peers since

	sample *event.Event // one recent line, for missing's evidence
}

// maxPeerTemplates bounds memory per class; templates past it aren't tracked.
const maxPeerTemplates = 50000

func newPeerOutlier(raw json.RawMessage, _ module.Env) (module.Detector, error) {
	d := &peerOutlier{
		GroupBy: "labels.class", Window: units.Duration(time.Hour), Every: units.Duration(5 * time.Minute),
		Baseline: units.Duration(7 * 24 * time.Hour), Learn: units.Duration(6 * time.Hour),
		MinPeers: 8, MaxShare: 0.05, BaseShare: 0.1, Refire: units.Duration(24 * time.Hour),
		MissingShare: 0.95, MinTokens: 2,
	}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	switch {
	case d.Window <= 0 || d.Every <= 0 || d.Baseline < d.Window:
		return nil, fmt.Errorf("window and every must be positive, baseline at least the window")
	case d.MinPeers < 3:
		return nil, fmt.Errorf("min_peers must be at least 3")
	case d.MaxShare <= 0 || d.MaxShare >= 0.5 || d.BaseShare < d.MaxShare || d.BaseShare >= 1:
		return nil, fmt.Errorf("need 0 < max_share < 0.5 and max_share <= base_share < 1")
	case d.MissingShare < 0.5 || d.MissingShare > 1:
		return nil, fmt.Errorf("missing_share must be between 0.5 and 1")
	}
	d.groups = map[string]*peerGroup{}
	d.reported = map[string]int64{}
	return d, nil
}

func (d *peerOutlier) Name() string { return "peer.outlier" }

// limit is how many of n nodes may log a message and still be "few".
func limit(share float64, n int) int { return max(1, int(math.Floor(share*float64(n)))) }

func (d *peerOutlier) Observe(e *event.Event, emit func(event.Finding)) {
	if e.Node == "" || e.Node == "?" {
		return
	}
	group := e.Get(d.GroupBy)
	if group == "" {
		group = "all"
	}
	now := e.Received.Unix()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started.IsZero() {
		d.started = e.Received
	}
	if e.Received.After(d.latest) {
		d.latest = e.Received
	}
	g := d.groups[group]
	if g == nil {
		g = &peerGroup{Nodes: map[string]*peerNode{}, Templates: map[string]*peerTmpl{}}
		d.groups[group] = g
	}
	// Every line counts as activity, whatever its template.
	n := g.Nodes[e.Node]
	if n == nil {
		n = &peerNode{Since: now}
		g.Nodes[e.Node] = n
	} else if now-n.Last > int64(d.Window.D()/time.Second) {
		n.Since = now
	}
	n.Last = max(n.Last, now)

	if e.TemplateID == "" || slices.Contains(d.SkipApps, e.App) ||
		(!d.AlsoRuleMatches && e.Get(RuleField) != "") || significantTokens(e.Template) < d.MinTokens {
		return
	}
	t := g.Templates[e.TemplateID]
	if t == nil {
		if len(g.Templates) >= maxPeerTemplates {
			return
		}
		t = &peerTmpl{App: e.App, Seen: map[string]int64{}}
		g.Templates[e.TemplateID] = t
	}
	t.Template = e.Template // the miner generalises it over time
	t.Seen[e.Node] = now
	if t.sample == nil || t.sample.Received.Unix() < now-int64(d.Every.D()/time.Second) {
		t.sample = sample(e)
	}
	// Only templates few nodes have ever logged can be rare; skip the
	// copy for the rest, which is nearly every line.
	if len(t.Seen) > limit(d.BaseShare, len(g.Nodes)) {
		return
	}
	if g.recent == nil {
		g.recent = map[string]map[string]*event.Event{}
	}
	r := g.recent[e.TemplateID]
	if r == nil {
		r = map[string]*event.Event{}
		g.recent[e.TemplateID] = r
	}
	if s := r[e.Node]; s == nil || event.SeverityRank(e.Severity) < event.SeverityRank(s.Severity) {
		r[e.Node] = sample(e)
	}
}

// sample copies an event for evidence. The copy has its own Fields map:
// later detectors may still add to the original's.
func sample(e *event.Event) *event.Event {
	cp := *e
	cp.Fields = maps.Clone(e.Fields)
	return &cp
}

// Tick evaluates every "every". The pipeline clock can jump far ahead at the
// end of a replay; the evaluation then runs at the last event's time, not
// at a time when every node looks silent.
func (d *peerOutlier) Tick(now time.Time, emit func(event.Finding)) {
	d.mu.Lock()
	if d.latest.IsZero() {
		d.mu.Unlock()
		return
	}
	if now.After(d.latest.Add(d.Every.D())) {
		now = d.latest.Add(d.Every.D())
	}
	if d.nextEval.IsZero() {
		d.nextEval = now.Truncate(d.Every.D()).Add(d.Every.D())
	}
	if now.Before(d.nextEval) {
		d.mu.Unlock()
		return
	}
	d.nextEval = now.Truncate(d.Every.D()).Add(d.Every.D())
	findings := d.evaluate(now)
	if now.Sub(d.lastPrune) >= time.Hour {
		d.prune(now)
		d.lastPrune = now
	}
	d.mu.Unlock()
	for _, f := range findings {
		emit(f)
	}
}

func (d *peerOutlier) evaluate(now time.Time) []event.Finding {
	ref := now.Unix()
	cut := ref - int64(d.Window.D()/time.Second)
	learning := now.Sub(d.started) < d.Learn.D()
	refire := int64(d.Refire.D() / time.Second)
	var out []event.Finding
	for _, name := range slices.Sorted(maps.Keys(d.groups)) {
		g := d.groups[name]
		recent := g.recent
		g.recent = nil
		active := 0
		for _, n := range g.Nodes {
			if n.Last >= cut {
				active++
			}
		}
		if learning || active < d.MinPeers {
			continue
		}
		few := limit(d.MaxShare, active)
		baseFew := limit(d.BaseShare, len(g.Nodes))

		for _, id := range slices.Sorted(maps.Keys(recent)) {
			t := g.Templates[id]
			if t == nil || len(t.Seen) > baseFew {
				continue // logged by many nodes over the baseline: it moves around, it isn't one node's
			}
			var senders []string
			for node, at := range t.Seen {
				if at >= cut {
					senders = append(senders, node)
				}
			}
			if len(senders) == 0 || len(senders) > few {
				continue
			}
			var fresh []*event.Event
			for _, node := range slices.Sorted(maps.Keys(recent[id])) {
				key := "rare|" + name + "|" + id + "|" + node
				if ref-d.reported[key] < refire {
					continue
				}
				d.reported[key] = ref
				fresh = append(fresh, recent[id][node])
			}
			if len(fresh) > 0 {
				out = append(out, d.rare(name, id, t, slices.Sorted(slices.Values(senders)), active, fresh))
			}
		}

		if d.Missing {
			out = append(out, d.missing(name, g, now, active, few)...)
		}
	}
	return out
}

func (d *peerOutlier) rare(group, id string, t *peerTmpl, senders []string, active int, fresh []*event.Event) event.Finding {
	sev := event.Low
	for _, e := range fresh {
		if event.SeverityRank(e.Severity) <= 3 {
			sev = event.Medium
		}
	}
	var who string
	if len(senders) == 1 {
		who = "Only " + senders[0] + " of " + plural(active, "active "+classNoun(group)+" node") + " logged this"
	} else {
		who = fmt.Sprintf("Only %d of %s (%s) logged this", len(senders), plural(active, "active "+classNoun(group)+" node"), strings.Join(senders, ", "))
	}
	app := t.App
	if app == "" {
		app = "(no app)"
	}
	var ev []event.Event
	for _, e := range fresh[:min(len(fresh), 5)] {
		ev = append(ev, *e)
	}
	return event.Finding{
		Time:        fresh[len(fresh)-1].Time,
		Kind:        event.Anomaly,
		Detector:    "peer.outlier",
		Fingerprint: "peer.outlier|rare|" + group + "|" + id,
		Severity:    sev,
		Score:       0.5 + 0.5*(1-float64(len(senders))/float64(active)),
		Nodes:       senders,
		Summary:     fmt.Sprintf("%s in the last %s: %s: %s", who, d.Window, app, clip(t.Template, 200)),
		Labels:      fresh[0].Labels,
		Evidence:    ev,
	}
}

// missing finds templates nearly all active nodes of the class log every
// window, and the few active nodes that haven't logged them for two
// windows. A node must have been active for two windows itself, so a node
// that just booted or a message that just started isn't "missing".
func (d *peerOutlier) missing(group string, g *peerGroup, now time.Time, active, few int) []event.Finding {
	ref := now.Unix()
	win := int64(d.Window.D() / time.Second)
	cut, cut2 := ref-win, ref-2*win
	refire := int64(d.Refire.D() / time.Second)
	need := int(math.Ceil(d.MissingShare * float64(active)))
	var out []event.Finding
	for _, id := range slices.Sorted(maps.Keys(g.Templates)) {
		t := g.Templates[id]
		k := 0
		for _, at := range t.Seen {
			if at >= cut {
				k++
			}
		}
		if k < need || k == active {
			if k < need {
				t.Common = 0
			} else if t.Common == 0 {
				t.Common = ref
			}
			continue
		}
		if t.Common == 0 {
			t.Common = ref
		}
		if ref-t.Common < win {
			continue // common for under a window: may be a one-off wave
		}
		var gone []string
		for node, n := range g.Nodes {
			if n.Last < cut || n.Since > cut2 {
				continue // not active, or not active long enough to judge
			}
			if t.Seen[node] < cut2 {
				gone = append(gone, node)
			}
		}
		if len(gone) == 0 || len(gone) > few {
			continue
		}
		slices.Sort(gone)
		var fresh []string
		for _, node := range gone {
			key := "missing|" + group + "|" + id + "|" + node
			if ref-d.reported[key] < refire {
				continue
			}
			d.reported[key] = ref
			fresh = append(fresh, node)
		}
		if len(fresh) == 0 {
			continue
		}
		app := t.App
		if app == "" {
			app = "(no app)"
		}
		f := event.Finding{
			Time:        now,
			Kind:        event.Config,
			Detector:    "peer.outlier",
			Fingerprint: "peer.outlier|missing|" + group + "|" + id,
			Severity:    event.Low,
			Score:       float64(k) / float64(active),
			Nodes:       gone,
			Summary: fmt.Sprintf("%s stopped logging what %d of %s log every %s: %s: %s",
				strings.Join(gone, ", "), k, plural(active, "active "+classNoun(group)+" node"), d.Window, app, clip(t.Template, 200)),
		}
		if t.sample != nil {
			f.Labels = t.sample.Labels
			f.Evidence = []event.Event{*t.sample} // what the peers log
		}
		out = append(out, f)
	}
	return out
}

// prune forgets nodes and senders older than the baseline, and reports
// older than the refire period.
func (d *peerOutlier) prune(now time.Time) {
	cut := now.Add(-d.Baseline.D()).Unix()
	for name, g := range d.groups {
		for node, n := range g.Nodes {
			if n.Last < cut {
				delete(g.Nodes, node)
			}
		}
		for id, t := range g.Templates {
			for node, at := range t.Seen {
				if at < cut {
					delete(t.Seen, node)
				}
			}
			if len(t.Seen) == 0 {
				delete(g.Templates, id)
			}
		}
		if len(g.Nodes) == 0 {
			delete(d.groups, name)
		}
	}
	rcut := now.Add(-d.Refire.D()).Unix()
	for k, at := range d.reported {
		if at < rcut {
			delete(d.reported, k)
		}
	}
}

func classNoun(group string) string {
	if group == "all" {
		return ""
	}
	return group
}

func plural(n int, noun string) string {
	noun = strings.Join(strings.Fields(noun), " ")
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

type peerState struct {
	Started  time.Time             `json:"started"`
	Groups   map[string]*peerGroup `json:"groups"`
	Reported map[string]int64      `json:"reported"`
}

func (d *peerOutlier) Save() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return json.Marshal(peerState{Started: d.started, Groups: d.groups, Reported: d.reported})
}

func (d *peerOutlier) Load(b []byte) error {
	var s peerState
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.started = s.Started
	for name, g := range s.Groups {
		if g == nil {
			delete(s.Groups, name)
			continue
		}
		if g.Nodes == nil {
			g.Nodes = map[string]*peerNode{}
		}
		if g.Templates == nil {
			g.Templates = map[string]*peerTmpl{}
		}
		for id, t := range g.Templates {
			if t == nil {
				delete(g.Templates, id)
			} else if t.Seen == nil {
				t.Seen = map[string]int64{}
			}
		}
	}
	if s.Groups != nil {
		d.groups = s.Groups
	}
	if s.Reported != nil {
		d.reported = s.Reported
	}
	return nil
}
