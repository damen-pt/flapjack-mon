package learn

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

// Marks are what an admin can say about an item. They win over what the
// boots show.
const (
	Auto     = ""         // decided from the boots
	Expected = "expected" // normal, there or not
	Required = "required" // reported when a boot lacks it
	Watch    = "watch"    // reported whenever a boot has it
)

// Marks lists them by the names the CLI and the sheet use.
var Marks = []string{"auto", Expected, Required, Watch}

// ParseMark reads a mark's name.
func ParseMark(s string) (string, error) {
	if s == "auto" {
		return Auto, nil
	}
	if s != Auto && slices.Contains(Marks, s) {
		return s, nil
	}
	return "", fmt.Errorf("unknown mark %q (%s)", s, strings.Join(Marks, ", "))
}

// What the baseline makes of an item.
const (
	StatusAlways = "always" // in nearly every boot: missed when absent
	StatusUsual  = "usual"  // normal, not in every boot
	StatusRare   = "rare"   // too few boots, or only one node's: reported
)

// Item is one thing a class logs when it boots.
type Item struct {
	ID       string    `json:"id"` // a template id, unit:NAME:JOB or rule:NAME
	App      string    `json:"app,omitempty"`
	Text     string    `json:"text"`
	Severity string    `json:"severity,omitempty"`
	Boots    int       `json:"boots"` // of the baseline's boots
	Nodes    []string  `json:"nodes,omitempty"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Status   string    `json:"status"`
	Mark     string    `json:"mark,omitempty"`
	Note     string    `json:"note,omitempty"`
	By       string    `json:"by,omitempty"`
}

// normal reports whether a boot may have the item without comment.
func (it *Item) normal() bool {
	switch it.Mark {
	case Expected, Required:
		return true
	case Watch:
		return false
	}
	return it.Status != StatusRare
}

// needed reports whether a boot must have the item. Nobody misses an error.
func (it *Item) needed() bool {
	return it.Mark == Required || it.Mark == Auto && it.Status == StatusAlways && !it.IsError()
}

// IsError reports whether it was logged at err or worse.
func (it *Item) IsError() bool { return it.Severity != "" && event.SeverityRank(it.Severity) <= 3 }

// Profile is a class's baseline.
type Profile struct {
	Class    string    `json:"class"`
	Ready    bool      `json:"ready"` // enough boots to judge others by
	Frozen   bool      `json:"frozen"`
	Boots    int       `json:"boots"` // it is made from
	MinBoots int       `json:"min_boots"`
	Nodes    []string  `json:"nodes"`
	LastBoot time.Time `json:"last_boot,omitzero"`
	Startup  float64   `json:"startup,omitempty"` // median seconds
	Slowest  float64   `json:"slowest,omitempty"`
	Notes    string    `json:"notes,omitempty"`
	Items    []*Item   `json:"items"`

	byID map[string]*Item
}

func (p *Profile) item(id string) *Item { return p.byID[id] }

// Item returns an item by its id, or nil.
func (p *Profile) Item(id string) *Item { return p.item(id) }

// State is the profile's state in a word.
func (p *Profile) State() string {
	switch {
	case p.Frozen:
		return "frozen"
	case p.Ready:
		return "ready"
	}
	return "learning"
}

// build works the baseline out from its boots, newest first, and the
// stored items with the admins' marks.
func build(p *Profile, boots []Boot, items []*Item, cfg Config) {
	p.Boots, p.MinBoots, p.Ready = len(boots), cfg.MinBoots, len(boots) >= cfg.MinBoots
	p.byID = map[string]*Item{}
	for _, it := range items {
		p.byID[it.ID] = it
	}
	lately := map[string]bool{} // in one of the last few boots
	var startups []float64
	for i, b := range boots {
		if i == 0 {
			p.LastBoot = b.Start
		}
		if !slices.Contains(p.Nodes, b.Node) {
			p.Nodes = append(p.Nodes, b.Node)
		}
		if b.Startup > 0 {
			startups = append(startups, b.Startup)
		}
		for id := range b.Items {
			it := p.byID[id]
			if it == nil {
				it = &Item{ID: id, Text: id}
				p.byID[id] = it
			}
			it.Boots++
			if !slices.Contains(it.Nodes, b.Node) {
				it.Nodes = append(it.Nodes, b.Node)
			}
			if i < cfg.Confirm {
				lately[id] = true
			}
		}
	}
	slices.Sort(p.Nodes)
	if len(startups) > 0 {
		slices.Sort(startups)
		p.Startup, p.Slowest = startups[len(startups)/2], startups[len(startups)-1]
	}
	for id, it := range p.byID {
		if it.Boots == 0 && it.Mark == Auto && it.Note == "" {
			delete(p.byID, id) // its boots are gone
			continue
		}
		slices.Sort(it.Nodes)
		// What only one node of several logs, or lacks, is that node's
		// peculiarity however often it reboots, not the class's habit.
		several := len(p.Nodes) > 1
		lacking := map[string]bool{}
		for _, b := range boots {
			if _, ok := b.Items[id]; !ok {
				lacking[b.Node] = true
			}
		}
		absent := p.Boots - it.Boots
		few := max(float64(cfg.Confirm-1), (1-cfg.MissingShare)*float64(p.Boots))
		switch {
		case it.Boots < cfg.Confirm || several && len(it.Nodes) < 2:
			it.Status = StatusRare
		// Not in the last few boots: the class has changed, stop asking.
		case absent == 0, several && len(lacking) == 1, float64(absent) <= few && lately[id]:
			it.Status = StatusAlways
		default:
			it.Status = StatusUsual
		}
		p.Items = append(p.Items, it)
	}
	slices.SortFunc(p.Items, func(a, b *Item) int {
		return cmp.Or(cmp.Compare(b.Boots, a.Boots), cmp.Compare(a.App, b.App), cmp.Compare(a.ID, b.ID))
	})
}

// Diff is one difference between a boot and its baseline.
type Diff struct {
	ID       string `json:"id"`
	Text     string `json:"text"`
	Severity string `json:"severity,omitempty"`
	Why      string `json:"why"`
}

// Report is how a boot differs from its class's baseline.
type Report struct {
	New        []Diff  `json:"new,omitempty"`
	Missing    []Diff  `json:"missing,omitempty"`
	Slow       float64 `json:"slow,omitempty"` // the usual startup, when this one took far longer
	Took       float64 `json:"took,omitempty"`
	Unfinished bool    `json:"unfinished,omitempty"`
}

func (r Report) Empty() bool {
	return len(r.New)+len(r.Missing) == 0 && r.Slow == 0 && !r.Unfinished
}

// compare judges a boot by the profile as it was before it.
func (p *Profile) compare(b Boot, describe func(id string) ItemInfo, cfg Config) Report {
	var r Report
	for id := range b.Items {
		it := p.item(id)
		info := describe(id)
		d := Diff{ID: id, Text: info.Text, Severity: info.Severity}
		switch {
		case it != nil && it.Mark == Watch:
			d.Why = "watched"
		case !p.Ready || strings.HasPrefix(id, "rule:"):
			continue // rules raise their own alerts
		case it == nil || it.Boots == 0 && it.Mark == Auto:
			d.Why = "never seen before"
		case it.normal():
			continue
		case it.Boots < cfg.Confirm:
			d.Why = fmt.Sprintf("in %d of %d earlier", it.Boots, p.Boots)
		default:
			d.Why = "only " + strings.Join(it.Nodes, ", ") + " logs it"
			if !slices.Contains(it.Nodes, b.Node) {
				continue // a second node: that makes it the class's
			}
		}
		r.New = append(r.New, d)
	}
	// Only a settled boot has had the time to log everything.
	if b.State == Complete {
		for _, it := range p.Items {
			if _, ok := b.Items[it.ID]; ok || !it.needed() || it.Mark != Required && (!p.Ready || strings.HasSuffix(b.Class, ShutdownSuffix)) {
				continue // what a node logs last depends on when its log shipping stops
			}
			why := fmt.Sprintf("in %d of %d earlier", it.Boots, p.Boots)
			if it.Mark == Required {
				why = "required"
			}
			r.Missing = append(r.Missing, Diff{ID: it.ID, Text: it.Text, Severity: it.Severity, Why: why})
		}
	}
	if p.Ready {
		r.Unfinished = b.State == Unfinished
		if p.Startup > 0 && b.Startup > cfg.SlowFactor*p.Startup {
			r.Slow, r.Took = p.Startup, b.Startup
		}
	}
	order := func(a, b Diff) int {
		return cmp.Or(cmp.Compare(event.SeverityRank(a.Severity), event.SeverityRank(b.Severity)), cmp.Compare(a.ID, b.ID))
	}
	slices.SortFunc(r.New, order)
	slices.SortFunc(r.Missing, order)
	return r
}

// key identifies the difference, so nodes that differ in the same way
// share an alert.
func (r Report) key() string {
	h := fnv.New64a()
	add := func(kind string, ds []Diff) {
		ids := make([]string, len(ds))
		for i, d := range ds {
			ids[i] = d.ID
		}
		slices.Sort(ids)
		fmt.Fprintln(h, kind, strings.Join(ids, " "))
	}
	add("new", r.New)
	add("missing", r.Missing)
	fmt.Fprintln(h, r.Slow > 0, r.Unfinished)
	return fmt.Sprintf("%012x", h.Sum64()&0xffffffffffff)
}

// serious: an error it hasn't logged before, a unit that didn't start,
// something an admin asked about, or no end to the startup.
func (r Report) serious() bool {
	return r.Unfinished ||
		slices.ContainsFunc(r.New, func(d Diff) bool {
			return d.Why == "watched" || d.Severity != "" && event.SeverityRank(d.Severity) <= 3
		}) ||
		slices.ContainsFunc(r.Missing, func(d Diff) bool { return d.Why == "required" || strings.HasPrefix(d.ID, "unit:") })
}

// Summary is the report in a line.
func (r Report) Summary() string {
	var out []string
	list := func(noun string, ds []Diff) {
		if len(ds) == 0 {
			return
		}
		var names []string
		for _, d := range ds[:min(len(ds), 3)] {
			names = append(names, clip(d.Text, 80))
		}
		s := fmt.Sprintf("%d %s (%s", len(ds), noun, strings.Join(names, "; "))
		if len(ds) > 3 {
			s += "; …"
		}
		out = append(out, s+")")
	}
	if r.Unfinished {
		out = append(out, "it never finished starting")
	}
	list("new", r.New)
	list("missing", r.Missing)
	if r.Slow > 0 {
		out = append(out, fmt.Sprintf("startup took %s, usually %s", secs(r.Took), secs(r.Slow)))
	}
	return strings.Join(out, ", ")
}

func secs(s float64) string {
	return time.Duration(s * float64(time.Second)).Round(time.Second).String()
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
