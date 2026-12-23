// Package learn builds a baseline of what each class of node does when it
// boots, from watching it boot, and reports the boots that differ.
//
// A boot starts when a node's journal boot id (_BOOT_ID) changes, or, for
// forwarders that don't send it, at the kernel's "Linux version" line. It
// has settled two minutes after systemd's "Startup finished" line. Until
// then the node's new-message, burst and peer findings are held back: a
// rebooting cluster logs hundreds of messages that are only new because
// nobody has seen it boot. The settled boot is compared with the class's
// baseline as a whole, which raises at most one finding, and then becomes
// part of the baseline.
//
// Going down is learned the same way, as a class of its own
// ("compute:shutdown"), from logind's announcement on.
//
// The baseline is worked out from the last boots of the class each time it
// is needed (profile.go), not kept as running totals, so a bad boot can be
// taken out again and old behaviour ages out by itself. What the admins
// say about it (marks, notes) is stored beside the boots and always wins.
//
// Rules are never silenced by learning: something that has been wrong since
// the first boot would teach itself as normal. Only an admin's mark does it.
package learn

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/detect"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/match"
	"github.com/damen-pt/flapmon/internal/units"
)

// Detector is the name on the findings this package raises.
const Detector = "learn.boot"

type Config struct {
	Disabled     bool           `json:"disabled,omitempty"`
	Scope        string         `json:"scope,omitempty"`         // event field that names the class (default labels.class)
	Window       units.Duration `json:"window,omitempty"`        // a boot that hasn't finished starting by then is reported (default 15m)
	Settle       units.Duration `json:"settle,omitempty"`        // a boot lasts this long after "Startup finished" (default 2m)
	MinBoots     int            `json:"min_boots,omitempty"`     // boots of a class before its baseline is used (default 5)
	Confirm      int            `json:"confirm,omitempty"`       // boots that make a message normal, or its absence (default 2)
	History      int            `json:"history,omitempty"`       // boots per class the baseline is made from (default 50)
	MissingShare float64        `json:"missing_share,omitempty"` // a message in this share of boots is missed when absent (default 0.95)
	SlowFactor   float64        `json:"slow_factor,omitempty"`   // startup this many times the median is slow (default 2)
}

// WithDefaults fills in unset values and checks the rest.
func (c Config) WithDefaults() (Config, error) {
	if c.Scope == "" {
		c.Scope = "labels.class"
	}
	if c.Window == 0 {
		c.Window = units.Duration(15 * time.Minute)
	}
	if c.Settle == 0 {
		c.Settle = units.Duration(2 * time.Minute)
	}
	if c.MinBoots == 0 {
		c.MinBoots = 5
	}
	if c.Confirm == 0 {
		c.Confirm = 2
	}
	if c.History == 0 {
		c.History = 50
	}
	if c.MissingShare == 0 {
		c.MissingShare = 0.95
	}
	if c.SlowFactor == 0 {
		c.SlowFactor = 2
	}
	switch {
	case c.Window < 0 || c.Settle < 0:
		return c, fmt.Errorf("learn: window and settle must be positive")
	case c.Confirm < 1 || c.MinBoots < c.Confirm || c.History < c.MinBoots:
		return c, fmt.Errorf("learn: need 1 <= confirm <= min_boots <= history")
	case c.MissingShare <= 0.5 || c.MissingShare > 1:
		return c, fmt.Errorf("learn: missing_share must be above 0.5 and at most 1")
	case c.SlowFactor <= 1:
		return c, fmt.Errorf("learn: slow_factor must be above 1")
	}
	return c, nil
}

// Path is where the baselines live, given the state directory.
func Path(stateDir string) string { return filepath.Join(stateDir, "learn.db") }

// How a boot ended.
const (
	Complete   = "complete"   // finished starting and settled
	Cut        = "cut"        // finished starting, rebooted before it settled
	Unfinished = "unfinished" // never finished starting
)

// ShutdownSuffix makes the class shutdowns are learned under.
const ShutdownSuffix = ":shutdown"

// Boot is one boot (or shutdown) of one node: what it logged, by item, and
// what the baseline made of it.
type Boot struct {
	ID      string         `json:"id"`
	Class   string         `json:"class"`
	Node    string         `json:"node"`
	Start   time.Time      `json:"start"`
	End     time.Time      `json:"end"`
	State   string         `json:"state"`
	Learned bool           `json:"learned"`           // part of the baseline
	Startup float64        `json:"startup,omitempty"` // seconds, from systemd
	Lines   int            `json:"lines"`
	Held    int            `json:"held"` // findings the baseline answered for
	Items   map[string]int `json:"items,omitempty"`
	Report  Report         `json:"report"`
}

// seen is an item in the boot being watched.
type seen struct {
	Count  int         `json:"count"`
	Sample event.Event `json:"sample"` // the most severe line
}

type openBoot struct {
	Class    string            `json:"class"`
	Labels   map[string]string `json:"labels,omitempty"`
	Start    time.Time         `json:"start"` // first line: its own time
	Received time.Time         `json:"received"`
	// Proven: known to be a boot, not a node first heard from mid-run.
	Proven   bool             `json:"proven"`
	Finished time.Time        `json:"finished"` // the "Startup finished" line's time
	SettleBy time.Time        `json:"settle_by"`
	Startup  float64          `json:"startup"`
	Last     time.Time        `json:"last"`
	Lines    int              `json:"lines"`
	Held     int              `json:"held"`
	Items    map[string]*seen `json:"items"`

	waiting []event.Finding // held until the boot is proven
}

type nodeState struct {
	Boots []string  `json:"boots,omitempty"` // boot ids seen, the running one last
	Open  *openBoot `json:"open,omitempty"`
	// The last closed boot, for findings that come after it: a burst is
	// reported when its minute ends.
	Class string    `json:"class,omitempty"`
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
}

// at returns the class whose baseline covers the node at t, and the boot if
// it's still open. The class is "" when the node was just running.
func (n *nodeState) at(t time.Time) (string, *openBoot) {
	switch {
	case n == nil:
	case n.Open != nil && t.After(n.Open.Start.Add(-slack)):
		return n.Open.Class, n.Open
	case !t.Before(n.From) && !t.After(n.To):
		return n.Class, nil
	}
	return "", nil
}

// slack: audit records carry no boot id and may be stamped a little before
// the first line that does.
const slack = time.Minute

// maxItems bounds what one boot can add to a baseline.
const maxItems = 5000

// keepBootIDs is how many old boot ids a node's late lines are known by.
const keepBootIDs = 8

// Learner watches boots. Observe, Tick and Keep run on the pipeline's
// goroutine; Context is safe from any.
type Learner struct {
	cfg   Config
	log   *slog.Logger
	store *Store

	mu       sync.Mutex
	nodes    map[string]*nodeState
	profiles map[string]*Profile // cache, dropped when the store changes
	lastPoll time.Time
	boots    int64
	held     int64
	reported int64
}

func New(cfg Config, path string, log *slog.Logger) (*Learner, error) {
	cfg, err := cfg.WithDefaults()
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	st, err := OpenStore(path, false)
	if err != nil {
		return nil, err
	}
	return &Learner{cfg: cfg, log: log, store: st, nodes: map[string]*nodeState{}, profiles: map[string]*Profile{}}, nil
}

func (l *Learner) Close() error { return l.store.Close() }

var (
	startupLine = match.MustCompile(`^Startup finished in .*\(kernel\).* = (?P<total>[^=]+?)\.?$`)
	goingDown   = match.MustCompile(`^(?:The system will (?:power off|reboot|halt)|System is (?:powering down|rebooting|halting))`)
	digits      = regexp.MustCompile(`[0-9a-f]{8,}|[0-9]+`)
)

// startupSeconds reads systemd's total: "2min 45.673s".
func startupSeconds(s string) float64 {
	d, err := time.ParseDuration(strings.NewReplacer(" ", "", "min", "m").Replace(s))
	if err != nil {
		return 0
	}
	return d.Seconds()
}

// itemOf is what an event counts as in a baseline: the rule that matched
// it, a systemd unit's job and its result, or else its message template.
// Templates alone would hide units: Drain folds "Reached target Timers" and
// "Reached target Paths" into one.
func itemOf(e *event.Event) string {
	if r := e.Get(detect.RuleField); r != "" {
		return "rule:" + r
	}
	if unit, res := e.Get("UNIT"), e.Get("JOB_RESULT"); e.App == "systemd" && unit != "" && res != "" {
		id := "unit:" + digits.ReplaceAllString(unit, "*") + ":" + e.Get("JOB_TYPE")
		if res != "done" {
			id += "-" + res
		}
		// Ids are words in the sheet, and these fields come from the log.
		if !strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || !unicode.IsPrint(r) }) {
			return id
		}
	}
	// "fj-check-<NUM>-r1n01": the miner masks the sender's name only as a
	// word, and here it would make every node's message its own.
	if e.TemplateID != "" && len(e.Node) > 2 && strings.Contains(e.Template, e.Node) {
		h := fnv.New64a()
		fmt.Fprint(h, e.App, "\x00", nodeless(e))
		return fmt.Sprintf("n%011x", h.Sum64()&0xfffffffffff)
	}
	return e.TemplateID
}

func nodeless(e *event.Event) string { return strings.ReplaceAll(e.Template, e.Node, "<NODE>") }

// Observe follows the event's node and returns the findings to raise now:
// findings less those the baseline answers for, plus the report of a boot
// this event ended. Call it when every detector is done with the event.
func (l *Learner) Observe(e *event.Event, findings []event.Finding) []event.Finding {
	if l == nil || e.Node == "" || e.Node == "?" {
		return findings
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.nodes[e.Node]
	if n == nil {
		n = &nodeState{}
		l.nodes[e.Node] = n
	}
	var out []event.Finding
	id := e.Get("_BOOT_ID")
	switch {
	case id != "" && !slices.Contains(n.Boots, id):
		// A node first heard from may have been up for days.
		out = append(out, l.close(e.Node, n, true)...)
		l.start(n, e, len(n.Boots) > 0)
		n.Boots = append(n.Boots, id)
		if len(n.Boots) > keepBootIDs {
			n.Boots = n.Boots[len(n.Boots)-keepBootIDs:]
		}
	case id != "" && id != n.Boots[len(n.Boots)-1]:
		return append(out, l.filter(findings)...) // a late line of an earlier boot
	case e.App == "kernel" && strings.HasPrefix(e.Message, "Linux version "):
		if len(n.Boots) == 0 && (n.Open == nil || e.Received.Sub(n.Open.Received) > 30*time.Second) {
			out = append(out, l.close(e.Node, n, true)...)
			l.start(n, e, true)
		} else if n.Open != nil {
			n.Open.prove()
		}
	case e.App == "systemd-logind" && goingDown.MatchString(e.Message) && (n.Open == nil || !n.Open.shutdown()):
		out = append(out, l.close(e.Node, n, true)...)
		l.start(n, e, true)
		b := n.Open
		b.Class += ShutdownSuffix
		b.Finished, b.SettleBy = e.Time, e.Received.Add(l.cfg.Settle.D())
	}
	// A backlog delivers days at once, so the line's own time also ends the
	// boot. Only against the startup line's: before it, a node without a
	// clock may still jump years.
	if b := n.Open; b != nil && !b.Finished.IsZero() && e.Time.After(b.Finished.Add(l.cfg.Settle.D())) {
		out = append(out, l.close(e.Node, n, false)...)
	}
	if b := n.Open; b != nil {
		l.record(b, e)
	}
	return append(out, l.filter(findings)...)
}

func (l *Learner) start(n *nodeState, e *event.Event, proven bool) {
	class := e.Get(l.cfg.Scope)
	if class == "" {
		class = "all"
	}
	n.Open = &openBoot{Class: class, Labels: e.Labels, Start: e.Time, Received: e.Received, Proven: proven,
		Last: e.Time, Items: map[string]*seen{}}
}

func (b *openBoot) shutdown() bool { return strings.HasSuffix(b.Class, ShutdownSuffix) }

// prove drops the findings held in case this wasn't a boot.
func (b *openBoot) prove() {
	b.Proven = true
	b.Held += len(b.waiting)
	b.waiting = nil
}

func (l *Learner) record(b *openBoot, e *event.Event) {
	b.Lines++
	if e.Time.After(b.Last) {
		b.Last = e.Time
	}
	if e.App == "systemd" && b.Finished.IsZero() {
		if f, ok := startupLine.Fields(e.Message); ok {
			b.Startup = startupSeconds(f["total"])
			b.Finished, b.SettleBy = e.Time, e.Received.Add(l.cfg.Settle.D())
			b.prove()
		}
	}
	id := itemOf(e)
	if id == "" {
		return
	}
	s := b.Items[id]
	if s == nil {
		if len(b.Items) >= maxItems {
			return
		}
		s = &seen{Sample: *e}
		b.Items[id] = s
	} else if event.SeverityRank(e.Severity) < event.SeverityRank(s.Sample.Severity) {
		s.Sample = *e
	}
	s.Count++
}

// Tick closes boots that have settled or run out of time.
func (l *Learner) Tick(now time.Time) []event.Finding {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Pick up the admins' changes.
	if now.Sub(l.lastPoll) >= 5*time.Second || now.Before(l.lastPoll) {
		l.lastPoll = now
		if l.store.Changed() {
			clear(l.profiles)
		}
	}
	var out []event.Finding
	for node, n := range l.nodes {
		b := n.Open
		if b == nil {
			continue
		}
		due := b.SettleBy
		if b.Finished.IsZero() {
			due = b.Received.Add(l.cfg.Window.D())
		}
		if !now.Before(due) {
			out = append(out, l.close(node, n, false)...)
		}
	}
	return out
}

// absorbed are the detectors whose findings a boot's baseline answers for:
// they flag what is unusual, not what is wrong.
var absorbed = []string{"template.new", "template.rate", "peer.outlier"}

// Keep reports whether a finding should be raised now. Findings about nodes
// that are all booting are held back when the baseline covers them.
func (l *Learner) Keep(f event.Finding) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.keep(f)
}

func (l *Learner) filter(findings []event.Finding) []event.Finding {
	var out []event.Finding
	for _, f := range findings {
		if l.keep(f) {
			out = append(out, f)
		}
	}
	return out
}

func (l *Learner) keep(f event.Finding) bool {
	if len(f.Nodes) == 0 {
		return true
	}
	rule := strings.HasPrefix(f.Detector, "rule:")
	if !rule && !slices.Contains(absorbed, f.Detector) {
		return true
	}
	var class string
	var open *openBoot
	for _, node := range f.Nodes {
		c, b := l.nodes[node].at(f.Time)
		if c == "" {
			return true
		}
		class = c
		if b != nil {
			open = b
		}
	}
	p := l.profile(class)
	if rule {
		if it := p.item(f.Detector); it == nil || (it.Mark != Expected && it.Mark != Required) {
			return true
		}
	} else if f.Severity >= event.Medium && p.Ready && len(f.Evidence) > 0 {
		// An error the baseline doesn't know can't wait for the boot to
		// settle, least of all when the boot is hanging on it.
		if it := p.item(itemOf(&f.Evidence[0])); it == nil || !it.normal() {
			return true
		}
	}
	l.held++
	if open != nil {
		if !open.Proven {
			open.waiting = append(open.waiting, f)
		} else {
			open.Held++
		}
	}
	return false
}

func (l *Learner) classOf(f event.Finding) string {
	k, ok := strings.CutPrefix(l.cfg.Scope, "labels.")
	if !ok || f.Labels[k] == "" {
		return "all"
	}
	return f.Labels[k]
}

func (l *Learner) profile(class string) *Profile {
	if p := l.profiles[class]; p != nil {
		return p
	}
	p, err := l.store.Profile(class, l.cfg)
	if err != nil {
		l.log.Warn("reading baseline", "class", class, "err", err)
		return &Profile{Class: class}
	}
	l.profiles[class] = p
	return p
}

// close ends a node's open boot: compares it with the baseline, stores it
// and returns the finding, if it differs.
func (l *Learner) close(node string, n *nodeState, rebooted bool) []event.Finding {
	b := n.Open
	if b == nil {
		return nil
	}
	n.Open = nil
	if !b.Proven {
		l.held -= int64(len(b.waiting))
		return b.waiting // it had been running all along
	}
	n.Class, n.From, n.To = b.Class, b.Start.Add(-slack), b.Last
	boot := Boot{ID: alertstore.NewID("b-", b.Received), Class: b.Class, Node: node, Start: b.Start, End: b.Last,
		State: Complete, Startup: b.Startup, Lines: b.Lines, Held: b.Held, Items: map[string]int{}}
	for id, s := range b.Items {
		boot.Items[id] = s.Count
	}
	switch {
	case b.Finished.IsZero():
		boot.State = Unfinished
	case rebooted && !b.shutdown():
		boot.State = Cut
	}
	p := l.profile(b.Class)
	boot.Learned = boot.State != Unfinished && !p.Frozen
	boot.Report = p.compare(boot, b.describe, l.cfg)
	l.boots++

	infos := make([]ItemInfo, 0, len(b.Items))
	for id := range b.Items {
		infos = append(infos, b.describe(id))
	}
	if err := l.store.AddBoot(boot, infos, l.cfg.History); err != nil {
		l.log.Error("storing boot", "node", node, "err", err)
	}
	delete(l.profiles, b.Class)
	l.log.Info("boot", "node", node, "class", b.Class, "state", boot.State, "startup_s", b.Startup, "lines", b.Lines, "held", b.Held,
		"new", len(boot.Report.New), "missing", len(boot.Report.Missing))
	if !p.Ready && l.profile(b.Class).Ready {
		l.log.Info("boot baseline ready; boots that differ from it are now reported", "class", b.Class, "boots", l.profile(b.Class).Boots)
	}
	if boot.Report.Empty() {
		return nil
	}
	l.reported++
	return []event.Finding{l.finding(boot, b)}
}

func (b *openBoot) describe(id string) ItemInfo {
	e := &b.Items[id].Sample
	text := nodeless(e)
	if text == "" || strings.HasPrefix(id, "unit:") {
		text = e.Message // the template has lost the unit's name
	}
	return ItemInfo{ID: id, App: e.App, Text: text, Severity: e.Severity, Seen: e.Time}
}

func (l *Learner) finding(boot Boot, b *openBoot) event.Finding {
	class, what := boot.Class, "Boot"
	if b.shutdown() {
		class, what = strings.TrimSuffix(class, ShutdownSuffix), "Shutdown"
	}
	f := event.Finding{
		Time: boot.End, Kind: event.Anomaly, Detector: Detector, Fingerprint: "learn.boot|" + boot.Class + "|" + boot.Report.key(),
		Severity: event.Low, Score: 0.6, Nodes: []string{boot.Node}, Labels: b.Labels,
		Summary: fmt.Sprintf("%s of %s differs from the %s baseline: %s", what, boot.Node, class, boot.Report.Summary()),
	}
	if boot.Report.serious() {
		f.Severity = event.Medium
	}
	for _, d := range boot.Report.New[:min(len(boot.Report.New), 10)] {
		f.Evidence = append(f.Evidence, b.Items[d.ID].Sample)
	}
	return f
}

// Context is what the baseline can tell the model about a finding: whether
// its node was booting, how usual the message is, and the admins' notes.
func (l *Learner) Context(f event.Finding) string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	base := l.profile(l.classOf(f))
	p := base
	var out []string
	busy := 0
	for _, node := range f.Nodes {
		if c, _ := l.nodes[node].at(f.Time); c != "" {
			busy++
			p = l.profile(c)
		}
	}
	doing, noun := "booting", "boots"
	if strings.HasSuffix(p.Class, ShutdownSuffix) {
		doing, noun = "shutting down", "shutdowns"
	}
	if busy > 0 && f.Detector != Detector {
		s := "The node was " + doing + " when this was logged."
		if len(f.Nodes) > 1 {
			s = fmt.Sprintf("%d of the %d nodes were %s when this was logged.", busy, len(f.Nodes), doing)
		}
		out = append(out, s)
		if len(f.Evidence) > 0 {
			if it := p.item(itemOf(&f.Evidence[0])); it != nil && p.Boots > 0 {
				out = append(out, fmt.Sprintf("It appeared in %d of the last %d %s of this class.", it.Boots, p.Boots, noun))
			}
		}
	}
	notes := func(id string) {
		if it := p.item(id); it != nil && it.Note != "" {
			out = append(out, "Administrators' note on this message: "+it.Note)
		}
	}
	for i := range f.Evidence[:min(len(f.Evidence), 10)] {
		notes(itemOf(&f.Evidence[i]))
	}
	for _, q := range []*Profile{base, p} {
		if q.Notes != "" {
			out = append(out, "Administrators' notes on class "+q.Class+": "+q.Notes)
		}
	}
	return strings.Join(slices.Compact(out), "\n")
}

// Stats are the learner's counters, for flapmon status.
type Stats struct {
	Booting  int   `json:"booting"`
	Boots    int64 `json:"boots"`
	Held     int64 `json:"held"`
	Reported int64 `json:"reported"`
}

func (l *Learner) Stats() *Stats {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s := &Stats{Boots: l.boots, Held: l.held, Reported: l.reported}
	for _, n := range l.nodes {
		if n.Open != nil && n.Open.Proven {
			s.Booting++
		}
	}
	return s
}

// Release returns findings held for boots that aren't proven, so shutting
// down doesn't lose them.
func (l *Learner) Release() []event.Finding {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []event.Finding
	for _, node := range slices.Sorted(maps.Keys(l.nodes)) {
		if b := l.nodes[node].Open; b != nil {
			l.held -= int64(len(b.waiting))
			out = append(out, b.waiting...)
			b.waiting = nil
		}
	}
	return out
}

// Finish ends the log at the end of a replay: boots that finished starting
// are judged, the others were cut off by the file and say nothing.
func (l *Learner) Finish() []event.Finding {
	out := l.Release()
	if l == nil {
		return out
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, node := range slices.Sorted(maps.Keys(l.nodes)) {
		n := l.nodes[node]
		if n.Open != nil && n.Open.Finished.IsZero() {
			n.Open = nil
		}
		out = append(out, l.close(node, n, true)...)
	}
	return out
}

// Save keeps the boots in progress and each node's boot ids: without them
// every node would look like it rebooted when the daemon restarts.
func (l *Learner) Save() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return json.Marshal(l.nodes)
}

func (l *Learner) Load(b []byte) error {
	m := map[string]*nodeState{}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for node, n := range m {
		if n == nil {
			delete(m, node)
		} else if n.Open != nil && n.Open.Items == nil {
			n.Open.Items = map[string]*seen{}
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nodes = m
	return nil
}
