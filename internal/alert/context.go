package alert

import (
	"cmp"
	"context"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/ring"
)

// rankContext picks the limit most useful lines from a node's window: lines
// sharing the evidence's template or process, errors, rare templates and
// lines close in time score highest, and no template gets more than two
// lines, so a chatty daemon can't crowd out the one line that explains the
// finding. Benchmarks showed more lines make small models worse; better
// lines don't.
func rankContext(cands []event.Event, f event.Finding, limit int) []event.Event {
	if len(cands) <= limit {
		return cands
	}
	templates, pids := map[string]bool{}, map[int]bool{}
	for _, e := range f.Evidence {
		templates[e.TemplateID] = true
		if e.PID != 0 {
			pids[e.PID] = true
		}
	}
	tkey := func(e *event.Event) string {
		if e.TemplateID != "" {
			return e.TemplateID
		}
		return e.App + "|" + e.Message
	}
	freq := map[string]int{}
	for i := range cands {
		freq[tkey(&cands[i])]++
	}
	type scored struct {
		i int
		s float64
	}
	sc := make([]scored, len(cands))
	for i := range cands {
		e := &cands[i]
		s := 0.0
		if (e.TemplateID != "" && templates[e.TemplateID]) || (e.PID != 0 && pids[e.PID]) {
			s += 4
		}
		switch r := event.SeverityRank(e.Severity); {
		case r <= 3:
			s += 3
		case r == 4:
			s += 1.5
		}
		s += 2 / float64(freq[tkey(e)])
		dt := math.Abs(e.Time.Sub(f.Time).Seconds())
		s += 2 * math.Exp(-dt/60)
		sc[i] = scored{i, s}
	}
	slices.SortStableFunc(sc, func(a, b scored) int { return cmp.Compare(b.s, a.s) })
	per := map[string]int{}
	var out []event.Event
	for _, x := range sc {
		e := cands[x.i]
		k := tkey(&e)
		if per[k] >= 2 {
			continue
		}
		per[k]++
		out = append(out, e)
		if len(out) == limit {
			break
		}
	}
	slices.SortStableFunc(out, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	return out
}

// lookups are the read-only tools the second opinion investigates with.
type lookups struct {
	ring  *ring.Ring
	store alertstore.Store
}

func (l lookups) NodeLogs(node string, t time.Time, window time.Duration, grep string, limit int) []event.Event {
	grep = strings.ToLower(grep)
	var out []event.Event
	for _, e := range l.ring.Around(node, t, window, 0, nil) {
		if grep == "" || strings.Contains(strings.ToLower(e.Message), grep) {
			out = append(out, e)
		}
	}
	if len(out) > limit {
		slices.SortStableFunc(out, func(a, b event.Event) int {
			return cmp.Compare(a.Time.Sub(t).Abs(), b.Time.Sub(t).Abs())
		})
		out = out[:limit]
		slices.SortStableFunc(out, func(a, b event.Event) int { return a.Time.Compare(b.Time) })
	}
	return out
}

func (l lookups) PeerCount(text string, t time.Time, window time.Duration) map[string]int {
	text = strings.ToLower(text)
	out := map[string]int{}
	if text == "" {
		return out
	}
	l.ring.Scan(t, window, func(e *event.Event) {
		if strings.Contains(strings.ToLower(e.Message), text) {
			out[e.Node]++
		}
	})
	return out
}

func (l lookups) PastAlerts(query string, limit int) []event.Precedent {
	as, err := l.store.Query(context.Background(), alertstore.Query{Text: query, Limit: limit})
	if err != nil {
		return nil
	}
	var out []event.Precedent
	for _, a := range as {
		p := event.Precedent{ID: a.ID, Summary: a.Summary, Seen: a.LastSeen, State: a.State}
		if a.Verdict != nil && a.Verdict.Model != "" {
			p.FalsePositive = &a.Verdict.FalsePositive
		}
		out = append(out, p)
	}
	return out
}
