// Package risk keeps a running score per user from the security findings
// that name them, so a pattern shows even when each finding alone is
// minor: alice refused by sudo, then denied SSH to the head node, then a
// setuid program crashing in her session. Each finding adds its severity's
// weight; the same detector on the same node adds less each time (a log
// curve, capped), while different detectors and nodes add in full, so
// breadth counts more than repetition. Findings on sensitive nodes (head,
// admin, management) weigh more. When a user's score over the window
// crosses a level, the scorer raises one alert for them at that level,
// listing what they did; it raises the next only if the score climbs to
// the next level. Scores decay as findings leave the window.
package risk

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

// Field is set on an event to the risk it added, and ActorField to the user
// it was charged to (not always the event's activity.actor: a refused login
// has no session, and the user comes from the line), for a heat map in the
// event store: sum(toFloat64OrZero(fields['flapmon.risk'])) by
// fields['flapmon.risk_actor'].
const (
	Field      = "flapmon.risk"
	ActorField = "flapmon.risk_actor"
)

type Config struct {
	Disabled        bool               `json:"disabled,omitempty"`
	Window          units.Duration     `json:"window,omitempty"`           // how long a finding counts (default 6h)
	Kinds           []string           `json:"kinds,omitempty"`            // finding kinds that count (default security)
	Weights         map[string]float64 `json:"weights,omitempty"`          // per severity (default low 1, medium 3, high 8, critical 15)
	Sensitive       map[string]string  `json:"sensitive,omitempty"`        // event path → regex marking a sensitive node (default labels.class head|admin|mgmt|management|infra|service)
	SensitiveFactor float64            `json:"sensitive_factor,omitempty"` // weight multiplier there (default 3)
	Levels          map[string]float64 `json:"levels,omitempty"`           // score that raises an alert at each severity (default medium 10, high 25, critical 60)
	Ignore          []string           `json:"ignore,omitempty"`           // actors never scored (service accounts)
}

func (c *Config) defaults() {
	if c.Window <= 0 {
		c.Window = units.Duration(6 * time.Hour)
	}
	if len(c.Kinds) == 0 {
		c.Kinds = []string{string(event.Security)}
	}
	if c.Weights == nil {
		c.Weights = map[string]float64{"low": 1, "medium": 3, "high": 8, "critical": 15}
	}
	if c.Sensitive == nil {
		c.Sensitive = map[string]string{"labels.class": "^(?:head|admin|mgmt|management|infra|service)$"}
	}
	if c.SensitiveFactor <= 0 {
		c.SensitiveFactor = 3
	}
	if c.Levels == nil {
		c.Levels = map[string]float64{"medium": 10, "high": 25, "critical": 60}
	}
}

// hit is one finding against an actor.
type hit struct {
	At        time.Time `json:"at"`
	Detector  string    `json:"detector"`
	Node      string    `json:"node"`
	Weight    float64   `json:"weight"` // severity weight × sensitive factor
	Sensitive bool      `json:"sensitive,omitempty"`
}

type actor struct {
	Hits     []hit             `json:"hits"`
	Level    event.Level       `json:"level"` // highest alert raised in this streak
	Hours    map[int64]float64 `json:"hours"` // unix hour → risk added
	evidence []event.Event
}

// maxHits bounds one actor's memory; the oldest go first.
const maxHits = 2000

type Scorer struct {
	cfg    Config
	kinds  map[event.Kind]bool
	sens   map[string]*regexp.Regexp
	levels []level // ascending
	ignore map[string]bool

	mu     sync.Mutex
	actors map[string]*actor
}

type level struct {
	sev   event.Level
	score float64
}

func New(cfg Config) (*Scorer, error) {
	cfg.defaults()
	s := &Scorer{cfg: cfg, kinds: map[event.Kind]bool{}, sens: map[string]*regexp.Regexp{}, ignore: map[string]bool{},
		actors: map[string]*actor{}}
	for _, k := range cfg.Kinds {
		s.kinds[event.Kind(k)] = true
	}
	for path, expr := range cfg.Sensitive {
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("risk: sensitive %s: %w", path, err)
		}
		s.sens[path] = re
	}
	for name, score := range cfg.Levels {
		l, err := event.ParseLevel(name)
		if err != nil || l < event.Low {
			return nil, fmt.Errorf("risk: level %q: %v", name, err)
		}
		s.levels = append(s.levels, level{l, score})
	}
	slices.SortFunc(s.levels, func(a, b level) int { return int(a.sev - b.sev) })
	for _, a := range cfg.Ignore {
		s.ignore[a] = true
	}
	return s, nil
}

// Actor is who a finding is about: the event's login user, else the user
// a rule captured from the line (a failed login has no session yet).
func Actor(e *event.Event) string {
	for _, k := range []string{"activity.actor", "user", "acct"} {
		if v := strings.Trim(e.Get(k), "`'\""); v != "" && v != "?" && v != "unset" && !strings.HasPrefix(v, "uid:4294967295") {
			return v
		}
	}
	return ""
}

// Observe scores a finding raised on e. It returns the risk added and, when
// the actor's score crossed a level, a finding to raise. It marks e with
// both fields when it adds risk.
func (s *Scorer) Observe(e *event.Event, f event.Finding) (added float64, out *event.Finding) {
	defer func() {
		if added > 0 {
			prev, _ := strconv.ParseFloat(e.Get(Field), 64)
			e.SetField(Field, strconv.FormatFloat(prev+added, 'f', 2, 64))
			e.SetField(ActorField, Actor(e))
		}
	}()
	if s == nil || !s.kinds[f.Kind] || f.Detector == "risk" {
		return 0, nil
	}
	name := Actor(e)
	if name == "" || s.ignore[name] {
		return 0, nil
	}
	w := s.cfg.Weights[f.Severity.String()]
	if w <= 0 {
		return 0, nil
	}
	sensitive := s.sensitive(e)
	if sensitive {
		w *= s.cfg.SensitiveFactor
	}
	now := e.Received
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.actors[name]
	if a == nil {
		a = &actor{Hours: map[int64]float64{}}
		s.actors[name] = a
	}
	before := score(a.Hits)
	a.Hits = append(a.Hits, hit{At: now, Detector: f.Detector, Node: e.Node, Weight: w, Sensitive: sensitive})
	if len(a.Hits) > maxHits {
		a.Hits = a.Hits[len(a.Hits)-maxHits:]
	}
	if len(a.evidence) < 10 {
		a.evidence = append(a.evidence, *e)
	} else {
		a.evidence[9] = *e
	}
	sc := score(a.Hits)
	added = sc - before
	h := now.Unix() / 3600
	a.Hours[h] += added
	for k := range a.Hours {
		if k < h-48 {
			delete(a.Hours, k)
		}
	}
	lv := s.levelOf(sc)
	if lv <= a.Level {
		return added, nil
	}
	a.Level = lv
	f2 := s.finding(name, a, sc, lv, now)
	return added, &f2
}

func (s *Scorer) sensitive(e *event.Event) bool {
	for path, re := range s.sens {
		if v := e.Get(path); v != "" && re.MatchString(v) {
			return true
		}
	}
	return false
}

func (s *Scorer) levelOf(sc float64) event.Level {
	lv := event.Unknown
	for _, l := range s.levels {
		if sc >= l.score {
			lv = l.sev
		}
	}
	return lv
}

// score sums each detector-on-node group: its heaviest weight times
// 1+log2(count), capped at 4 so one noisy rule can't make a user critical
// alone.
func score(hits []hit) float64 {
	type g struct {
		w float64
		n int
	}
	groups := map[string]*g{}
	for _, h := range hits {
		k := h.Detector + "\x00" + h.Node
		x := groups[k]
		if x == nil {
			x = &g{}
			groups[k] = x
		}
		x.n++
		x.w = max(x.w, h.Weight)
	}
	var sc float64
	for _, x := range groups {
		sc += x.w * min(1+math.Log2(float64(x.n)), 4)
	}
	return sc
}

func (s *Scorer) finding(name string, a *actor, sc float64, lv event.Level, now time.Time) event.Finding {
	r := summarize(name, a.Hits)
	var parts []string
	for _, d := range r.Detectors {
		p := strings.TrimPrefix(d.Name, "rule:")
		if d.Count > 1 {
			p += fmt.Sprintf("×%d", d.Count)
		}
		parts = append(parts, p)
	}
	where := fmt.Sprintf("%d node", len(r.Nodes))
	if len(r.Nodes) != 1 {
		where += "s"
	}
	if len(r.Sensitive) > 0 {
		where += " including " + strings.Join(r.Sensitive, ", ")
	}
	sum := fmt.Sprintf("%s: risk %.0f from %d security findings by %d detectors on %s within %s: %s",
		name, sc, r.Findings, len(r.Detectors), where, s.cfg.Window, strings.Join(parts, ", "))
	return event.Finding{
		Time: now, Kind: event.Security, Detector: "risk", Fingerprint: "risk|" + name + "|" + lv.String(),
		Severity: lv, Score: sc, Count: 1, Nodes: r.Nodes, Summary: sum,
		Labels: map[string]string{"actor": name}, Evidence: slices.Clone(a.evidence),
	}
}

// Tick forgets findings older than the window. A user whose score falls
// below the first level starts a new streak: the next rise alerts again.
func (s *Scorer) Tick(now time.Time) {
	if s == nil {
		return
	}
	cutoff := now.Add(-s.cfg.Window.D())
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, a := range s.actors {
		i := 0
		for i < len(a.Hits) && a.Hits[i].At.Before(cutoff) {
			i++
		}
		a.Hits = a.Hits[i:]
		if s.levelOf(score(a.Hits)) == event.Unknown {
			a.Level = event.Unknown
		}
		h := now.Unix() / 3600
		for k := range a.Hours {
			if k < h-48 {
				delete(a.Hours, k)
			}
		}
		if len(a.Hits) == 0 && len(a.Hours) == 0 {
			delete(s.actors, name)
		}
	}
}

// Detector is one detector's part of a user's score.
type Detector struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Report is one user's standing, for flapmon risk.
type Report struct {
	Actor     string     `json:"actor"`
	Score     float64    `json:"score"`
	Level     string     `json:"level"` // what the score is worth now ("" below the first level)
	Findings  int        `json:"findings"`
	Detectors []Detector `json:"detectors"` // most findings first
	Nodes     []string   `json:"nodes"`
	Sensitive []string   `json:"sensitive,omitempty"` // sensitive nodes among them
	Last      time.Time  `json:"last"`
	Hours     []float64  `json:"hours"` // risk added per hour, oldest first, the last ending now
}

func summarize(name string, hits []hit) Report {
	r := Report{Actor: name, Findings: len(hits)}
	counts := map[string]int{}
	for _, h := range hits {
		counts[h.Detector]++
		if h.Node != "" && !slices.Contains(r.Nodes, h.Node) {
			r.Nodes = append(r.Nodes, h.Node)
		}
		if h.Sensitive && !slices.Contains(r.Sensitive, h.Node) {
			r.Sensitive = append(r.Sensitive, h.Node)
		}
		if h.At.After(r.Last) {
			r.Last = h.At
		}
	}
	for _, d := range slices.Sorted(maps.Keys(counts)) {
		r.Detectors = append(r.Detectors, Detector{d, counts[d]})
	}
	slices.SortStableFunc(r.Detectors, func(a, b Detector) int { return b.Count - a.Count })
	slices.Sort(r.Nodes)
	slices.Sort(r.Sensitive)
	return r
}

// Reports lists users with risk in the window or the last `hours` hours,
// highest score first.
func (s *Scorer) Reports(now time.Time, hours int) []Report {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Report
	h := now.Unix() / 3600
	for name, a := range s.actors {
		r := summarize(name, a.Hits)
		r.Score = score(a.Hits)
		if lv := s.levelOf(r.Score); lv != event.Unknown {
			r.Level = lv.String()
		}
		r.Hours = make([]float64, hours)
		for i := range hours {
			r.Hours[i] = a.Hours[h-int64(hours-1-i)]
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Report) int {
		if a.Score != b.Score {
			return int(math.Copysign(1, b.Score-a.Score))
		}
		return strings.Compare(a.Actor, b.Actor)
	})
	return out
}

// Levels returns the alert levels' scores, for drawing a heat map's scale.
func (s *Scorer) Levels() map[string]float64 { return s.cfg.Levels }

func (s *Scorer) Save() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(s.actors)
}

func (s *Scorer) Load(b []byte) error {
	m := map[string]*actor{}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for _, a := range m {
		if a.Hours == nil {
			a.Hours = map[int64]float64{}
		}
	}
	s.mu.Lock()
	s.actors = m
	s.mu.Unlock()
	return nil
}
