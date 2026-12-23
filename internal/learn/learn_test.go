package learn

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/detect"
	"github.com/damen-pt/flapmon/internal/event"
)

// lab feeds a Learner made-up boots.
type lab struct {
	t     *testing.T
	l     *Learner
	path  string
	now   time.Time
	boots int
}

func newLab(t *testing.T, cfg Config) *lab {
	t.Helper()
	path := filepath.Join(t.TempDir(), "learn.db")
	l, err := New(cfg, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return &lab{t: t, l: l, path: path, now: time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)}
}

func (b *lab) line(node, boot, app, msg string, fields map[string]any) event.Event {
	e := event.Event{Time: b.now, Received: b.now, Node: node, App: app, Severity: "info", Message: msg, Template: msg,
		TemplateID: strings.ReplaceAll(app+"."+msg, " ", "_"), Labels: map[string]string{"class": "compute"}, Fields: map[string]any{}}
	if boot != "" {
		e.Fields["_BOOT_ID"] = boot
	}
	for k, v := range fields {
		if k == "severity" {
			e.Severity = v.(string)
		} else {
			e.Fields[k] = v
		}
	}
	return e
}

func newTemplate(e event.Event) event.Finding {
	f := event.Finding{Time: e.Time, Kind: event.Anomaly, Detector: "template.new", Severity: event.Low, Nodes: []string{e.Node},
		Labels: e.Labels, Evidence: []event.Event{e}, Fingerprint: e.TemplateID}
	if event.SeverityRank(e.Severity) <= 3 {
		f.Severity = event.Medium
	}
	return f
}

// send passes a line with the finding template.new would raise for it.
func (b *lab) send(e event.Event) []event.Finding {
	b.now = b.now.Add(100 * time.Millisecond)
	return b.l.Observe(&e, []event.Finding{newTemplate(e)})
}

func unit(name, result string) map[string]any {
	return map[string]any{"UNIT": name, "JOB_TYPE": "start", "JOB_RESULT": result}
}

const started = "Startup finished in 555ms (kernel) + 1min 8.568s (initrd) + 1.736s (userspace) = 1min 10.860s."

// boot runs a whole boot of node, with extra messages, and lets it settle.
func (b *lab) boot(node string, extra ...string) []event.Finding {
	b.boots++
	id := fmt.Sprintf("boot%d", b.boots)
	var out []event.Finding
	out = append(out, b.send(b.line(node, id, "systemd", "Started Slurm node daemon.", unit("slurmd.service", "done")))...)
	out = append(out, b.send(b.line(node, "", "audit", "SERVICE_START unit=slurmd", nil))...) // no boot id
	for _, m := range extra {
		f := map[string]any{}
		if strings.HasPrefix(m, "error") {
			f["severity"] = "err"
		}
		out = append(out, b.send(b.line(node, id, "app", m, f))...)
	}
	out = append(out, b.send(b.line(node, id, "systemd", started, nil))...)
	return append(out, b.settle()...)
}

func (b *lab) settle() []event.Finding {
	b.now = b.now.Add(3 * time.Minute)
	return b.l.Tick(b.now)
}

func (b *lab) quiet(fs []event.Finding, what string) {
	b.t.Helper()
	if len(fs) != 0 {
		b.t.Fatalf("%s: raised %d findings, first %s: %s", what, len(fs), fs[0].Detector, fs[0].Summary)
	}
}

func (b *lab) one(fs []event.Finding, want ...string) event.Finding {
	b.t.Helper()
	if len(fs) != 1 || fs[0].Detector != Detector {
		b.t.Fatalf("want one %s finding, got %+v", Detector, fs)
	}
	for _, w := range want {
		if !strings.Contains(fs[0].Summary, w) {
			b.t.Errorf("summary %q lacks %q", fs[0].Summary, w)
		}
	}
	return fs[0]
}

// ready learns five boots over three nodes. The first is of a node the
// learner has never heard from.
func (b *lab) ready() {
	b.t.Helper()
	for i := range 5 {
		b.quiet(b.boot(fmt.Sprintf("n%d", i%3), "hello"), "learning")
	}
	if p := b.profile("compute"); !p.Ready || p.Boots != 5 || len(p.Nodes) != 3 {
		b.t.Fatalf("baseline after 5 boots: %+v", p)
	}
}

func (b *lab) profile(class string) *Profile {
	b.t.Helper()
	p, err := b.l.store.Profile(class, b.l.cfg)
	if err != nil {
		b.t.Fatal(err)
	}
	return p
}

func TestLearnsThenReportsDifferences(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	p := b.profile("compute")
	if p.Startup != 70.86 {
		t.Errorf("startup = %v", p.Startup)
	}
	if it := p.Item("unit:slurmd.service:start"); it == nil || it.Status != StatusAlways || it.Boots != 5 {
		t.Errorf("slurmd's start: %+v", it)
	}
	b.quiet(b.boot("n0", "hello"), "a normal boot")

	f := b.one(b.boot("n1", "hello", "odd"), "Boot of n1", "compute baseline", "1 new (odd)")
	if f.Severity != event.Low || len(f.Evidence) != 1 || f.Nodes[0] != "n1" {
		t.Errorf("finding: %+v", f)
	}
	// The same difference on another node is the same alert, and twice is
	// how often it takes to become normal.
	if g := b.one(b.boot("n2", "hello", "odd")); g.Fingerprint != f.Fingerprint {
		t.Error("same difference, different fingerprint")
	}
	b.quiet(b.boot("n0", "hello", "odd"), "a confirmed message")

	// Gone from one node is that node's trouble, for as long as it lasts.
	for range 3 {
		b.one(b.boot("n1"), "1 missing (hello)")
	}
	// Gone from another too, the class has changed.
	b.one(b.boot("n2"), "1 missing (hello)")
	b.quiet(b.boot("n0"), "a message confirmed gone")
}

func TestOneNodesHabitIsNotTheClasss(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	for range 4 {
		b.one(b.boot("n1", "hello", "disk trouble"), "1 new (disk trouble)")
		b.quiet(b.boot("n2", "hello"), "its peer")
	}
}

func TestErrorsAndRulesDontWait(t *testing.T) {
	b := newLab(t, Config{})
	rule := func(node string) []event.Finding {
		e := b.line(node, "", "audit", "chmod u+s", map[string]any{detect.RuleField: "audit.setuid"})
		return b.l.Observe(&e, []event.Finding{{Time: b.now, Detector: "rule:audit.setuid", Kind: event.Security, Severity: event.High,
			Nodes: []string{node}, Labels: e.Labels, Evidence: []event.Event{e}}})
	}
	for i := range 5 {
		node := fmt.Sprintf("n%d", i%3)
		b.send(b.line(node, fmt.Sprintf("r%d", i), "systemd", "up", nil))
		if fs := rule(node); len(fs) != 1 {
			t.Fatalf("boot %d: a rule was held back while learning", i)
		}
		b.send(b.line(node, fmt.Sprintf("r%d", i), "systemd", started, nil))
		b.quiet(b.settle(), "learning")
	}
	b.send(b.line("n0", "r9", "systemd", "up", nil))
	if fs := rule("n0"); len(fs) != 1 {
		t.Fatal("a rule that matched in every boot was silenced without an admin's mark")
	}
	fs := b.send(b.line("n0", "r9", "app", "cannot mount /home", map[string]any{"severity": "err"}))
	if len(fs) != 1 || fs[0].Detector != "template.new" {
		t.Fatalf("an unknown error should be raised at once, got %+v", fs)
	}

	// The CLI marks it from another process.
	s, err := OpenStore(b.path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Change("compute", []Edit{{ID: "rule:audit.setuid", Mark: Expected, Note: "auditctl loading its rules"}}, nil, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	b.now = b.now.Add(10 * time.Second)
	b.l.Tick(b.now)
	b.quiet(rule("n0"), "a rule marked expected")
	b.send(b.line("n0", "r9", "systemd", started, nil))
	b.settle()
	b.now = b.now.Add(time.Hour)
	if fs := rule("n0"); len(fs) != 1 {
		t.Fatal("marked expected at boot, silenced an hour later")
	}
}

func TestNobodyMissesAnError(t *testing.T) {
	b := newLab(t, Config{})
	for i := range 5 {
		b.boot(fmt.Sprintf("n%d", i%3), "error: no config")
	}
	if it := b.profile("compute").Item("app.error:_no_config"); it.Status != StatusAlways || !it.IsError() {
		t.Fatalf("%+v", it)
	}
	b.quiet(b.boot("n0"), "a boot without the usual error")
}

func TestMarks(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	mark := func(id, m string) {
		if err := b.l.store.Change("compute", []Edit{{ID: id, Mark: m}}, nil, nil, "alice"); err != nil {
			t.Fatal(err)
		}
		clear(b.l.profiles) // same connection: Changed doesn't see it
	}
	mark("app.hello", Watch)
	if f := b.one(b.boot("n0", "hello"), "1 new (hello)"); f.Severity != event.Medium {
		t.Errorf("watched: %v", f.Severity)
	}
	mark("app.hello", Expected)
	b.quiet(b.boot("n0"), "expected, absent")
	b.quiet(b.boot("n0", "hello"), "expected, present")
	mark("unit:munge.service:start", Required)
	for range 4 { // never adapts
		b.one(b.boot("n0"), "1 missing (unit:munge.service:start)")
	}
}

func TestWhatIsNotABoot(t *testing.T) {
	b := newLab(t, Config{})
	// A node first heard from mid-run: its findings are only delayed.
	b.quiet(b.send(b.line("n0", "old", "app", "x", nil)), "held")
	b.now = b.now.Add(16 * time.Minute)
	if fs := b.l.Tick(b.now); len(fs) != 1 || fs[0].Detector != "template.new" {
		t.Fatalf("held findings not released: %+v", fs)
	}
	if p := b.profile("compute"); p.Boots != 0 {
		t.Error("learned from a node that didn't boot")
	}
	// A late line of the boot before isn't a reboot.
	b.send(b.line("n0", "new", "systemd", started, nil))
	if fs := b.send(b.line("n0", "old", "app", "y", nil)); b.l.nodes["n0"].Boots[1] != "new" || b.l.nodes["n0"].Open == nil {
		t.Errorf("a late line ended the boot: %+v", fs)
	}
	b.settle()
	// Running nodes are left alone.
	if fs := b.send(b.line("n0", "new", "app", "z", nil)); len(fs) != 1 {
		t.Error("held a finding of a running node")
	}
}

func TestUnfinishedSlowAndCut(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	b.send(b.line("n0", "hang", "app", "hello", nil))
	b.now = b.now.Add(16 * time.Minute)
	if f := b.one(b.l.Tick(b.now), "never finished starting"); f.Severity != event.Medium {
		t.Errorf("unfinished: %v", f.Severity)
	}
	if p := b.profile("compute"); p.Boots != 5 {
		t.Error("learned from a boot that never finished")
	}
	// Rebooted right after starting: nothing is missing, it had no time.
	b.send(b.line("n1", "cut", "systemd", started, nil))
	b.quiet(b.send(b.line("n1", "cut2", "app", "hello", nil)), "cut boot")
	b.send(b.line("n1", "cut2", "systemd", "Started Slurm node daemon.", unit("slurmd.service", "done")))
	b.send(b.line("n1", "cut2", "audit", "SERVICE_START unit=slurmd", nil))
	b.send(b.line("n1", "cut2", "systemd", strings.Replace(started, "= 1min 10", "= 5min 10", 1), nil))
	b.one(b.settle(), "startup took 5m11s, usually 1m11s")
	bs, err := b.l.store.Boots("compute", "n1", 2)
	if err != nil || bs[0].State != Complete || bs[1].State != Cut {
		t.Errorf("states: %+v, %v", bs, err)
	}
}

func TestShutdownIsItsOwnClass(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	b.quiet(b.send(b.line("n0", "boot4", "systemd-logind", "The system will power off now!", nil)), "announcement")
	b.quiet(b.send(b.line("n0", "boot4", "systemd", "Stopped target Basic System.", nil)), "shutdown")
	b.quiet(b.boot("n0", "hello"), "the boot after it")
	p := b.profile("compute" + ShutdownSuffix)
	if p.Boots != 1 || p.Item("systemd.Stopped_target_Basic_System.") == nil {
		t.Errorf("shutdown not learned: %+v", p)
	}
	if b.profile("compute").Item("systemd.Stopped_target_Basic_System.") != nil {
		t.Error("shutdown messages in the boot baseline")
	}
}

func TestBacklogEndsBootByItsOwnClock(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	at := b.now
	e := b.line("n0", "b", "systemd", started, nil)
	b.l.Observe(&e, nil)
	e = b.line("n0", "b", "app", "hours later", nil)
	e.Time, e.Received = at.Add(5*time.Hour), at
	if fs := b.l.Observe(&e, []event.Finding{newTemplate(e)}); !slices.ContainsFunc(fs, func(f event.Finding) bool { return f.Detector == "template.new" }) {
		t.Error("a line from hours after the boot was held")
	}
	if b.profile("compute").Item("app.hours_later") != nil {
		t.Error("and learned as part of it")
	}
}

func TestRestartKeepsBoots(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	b.send(b.line("n0", "mid", "app", "hello", nil))
	state, err := b.l.Save()
	if err != nil {
		t.Fatal(err)
	}
	b.l.Close()
	if b.l, err = New(Config{}, b.path, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.l.Load(state); err != nil {
		t.Fatal(err)
	}
	b.quiet(b.send(b.line("n1", "boot5", "app", "hello", nil))[1:], "still running")
	b.send(b.line("n0", "", "audit", "SERVICE_START unit=slurmd", nil))
	b.send(b.line("n0", "mid", "systemd", "Started Slurm node daemon.", unit("slurmd.service", "done")))
	b.send(b.line("n0", "mid", "systemd", started, nil))
	b.quiet(b.settle(), "a boot that spans the restart")
	if p := b.profile("compute"); p.Boots != 6 {
		t.Errorf("%d boots, want 6", p.Boots)
	}
}

func TestExcludeForgetFreezeReset(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	b.boot("n1", "hello", "odd")
	b.boot("n2", "hello", "odd")
	s := b.l.store
	bs, _ := s.Boots("", "n2", 1)
	if _, err := s.SetLearned(bs[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if it := b.profile("compute").Item("app.odd"); it.Boots != 1 || it.Status != StatusRare {
		t.Errorf("after excluding a boot: %+v", it)
	}
	if _, err := s.SetLearned(bs[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.Change("compute", []Edit{{ID: "app.odd", Forget: true}}, nil, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if it := b.profile("compute").Item("app.odd"); it != nil {
		t.Errorf("forgotten, still there: %+v", it)
	}
	if err := s.SetFrozen("compute", true); err != nil {
		t.Fatal(err)
	}
	clear(b.l.profiles)
	for range 3 {
		b.one(b.boot("n0", "hello", "odd"), "1 new (odd)")
	}
	if p := b.profile("compute"); p.Boots != 7 || p.State() != "frozen" {
		t.Errorf("frozen baseline moved: %d boots, %s", p.Boots, p.State())
	}
	if err := s.Change("compute", []Edit{{ID: "app.hello", Mark: Required}}, nil, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Reset("compute"); err != nil {
		t.Fatal(err)
	}
	if p := b.profile("compute"); p.Boots != 0 || len(p.Items) != 1 || p.Items[0].Mark != Required {
		t.Errorf("reset should keep only marks: %+v", p)
	}
	if err := s.SetFrozen("gpu", true); err == nil || !strings.Contains(err.Error(), "compute") {
		t.Errorf("unknown class: %v", err)
	}
}

func TestHistoryIsBounded(t *testing.T) {
	b := newLab(t, Config{History: 6})
	b.ready()
	b.boot("n1", "hello", "odd")
	for range 7 {
		b.boot("n0", "hello")
	}
	p := b.profile("compute")
	if p.Boots != 6 || p.Item("app.odd") != nil {
		t.Errorf("old boots kept: %d boots, odd %+v", p.Boots, p.Item("app.odd"))
	}
}

func TestContext(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	notes := "Diskless: slurmd fetches its config from the head."
	if err := b.l.store.Change("compute", []Edit{{ID: "app.hello", Note: "harmless"}}, &notes, nil, "alice"); err != nil {
		t.Fatal(err)
	}
	clear(b.l.profiles)
	e := b.line("n0", "ctx", "app", "hello", nil)
	b.l.Observe(&e, nil)
	got := b.l.Context(newTemplate(e))
	for _, w := range []string{"was booting", "in 5 of the last 5 boots", "harmless", notes} {
		if !strings.Contains(got, w) {
			t.Errorf("context lacks %q:\n%s", w, got)
		}
	}
	b.now = b.now.Add(20 * time.Hour)
	if got := b.l.Context(newTemplate(b.line("n1", "", "x", "y", nil))); strings.Contains(got, "booting") || !strings.Contains(got, notes) {
		t.Errorf("running node's context: %s", got)
	}
}

func TestItemOf(t *testing.T) {
	b := newLab(t, Config{})
	for _, tc := range []struct {
		node, app, tmpl string
		fields          map[string]any
		want            string
	}{
		{"n0", "systemd", "x", unit("user@1000.service", "done"), "unit:user@*.service:start"},
		{"n0", "systemd", "x", unit("slurmd.service", "failed"), "unit:slurmd.service:start-failed"},
		{"n0", "systemd", "x", unit("a b.service", "done"), "systemd.x"},
		{"n0", "evil", "x", unit("slurmd.service", "done"), "evil.x"},
		{"n0", "sshd", "x", map[string]any{detect.RuleField: "ssh.root_login"}, "rule:ssh.root_login"},
	} {
		e := b.line(tc.node, "", tc.app, tc.tmpl, tc.fields)
		if got := itemOf(&e); got != tc.want {
			t.Errorf("%s %v: %q, want %q", tc.app, tc.fields, got, tc.want)
		}
	}
	x, y := b.line("r1n01", "", "check", "fj-check-r1n01", nil), b.line("r1n02", "", "check", "fj-check-r1n02", nil)
	if itemOf(&x) != itemOf(&y) {
		t.Error("a message naming its node differs per node")
	}
}

func TestSheetRoundTrip(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	b.boot("n1", "hello", "text with # and note: in it")
	if err := b.l.store.Change("compute", []Edit{{ID: "app.hello", Mark: Expected, Note: "fine"}}, new("line one\nitems: # two"), nil, "alice"); err != nil {
		t.Fatal(err)
	}
	p := b.profile("compute")
	var buf bytes.Buffer
	if err := WriteSheet(&buf, p); err != nil {
		t.Fatal(err)
	}
	sh, err := ReadSheet(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("%v in\n%s", err, buf.String())
	}
	if ch := sh.Changes(p); len(ch) != 0 || sh.Class != "compute" || *sh.Frozen || *sh.Notes != p.Notes {
		t.Fatalf("an untouched sheet changes something: %+v, notes %q", ch, *sh.Notes)
	}

	edited := strings.Replace(buf.String(), "learning: on", "learning: frozen", 1)
	edited = strings.Replace(edited, "expected  always", "watch     always", 1)
	edited = strings.Replace(edited, "note: fine", "note: not fine", 1)
	edited += "required unit:munge.service:start\n"
	if sh, err = ReadSheet(strings.NewReader(edited)); err != nil {
		t.Fatal(err)
	}
	ch := sh.Changes(p)
	want := []Edit{{ID: "app.hello", Mark: Watch, Note: "not fine"}, {ID: "unit:munge.service:start", Mark: Required}}
	if !slices.Equal(ch, want) || !*sh.Frozen {
		t.Errorf("changes: %+v", ch)
	}

	for in, want := range map[string]string{
		"class: c\nitems:\nmaybe x":         "line 3: unknown mark",
		"class: c\nitems:\nauto x\nwatch x": "line 4: x is listed twice",
		"class: c\nitems:\n  note: lost":    "line 3: expected",
		"class: c\nlearning: off":           "line 2: learning is",
		"class: c\nitems:\nauto a b c":      "line 3: expected",
		"items:\nauto x":                    "no \"class: NAME\"",
		"class: c\nnonsense":                "line 2: unexpected",
	} {
		if _, err := ReadSheet(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
}

func TestMatch(t *testing.T) {
	b := newLab(t, Config{})
	b.ready()
	p := b.profile("compute")
	for arg, want := range map[string]string{"unit:slurmd.service:start": "unit:slurmd.service:start", "unit:sl": "unit:slurmd.service:start", "unit:*": "unit:slurmd.service:start"} {
		if got, err := p.Match(arg); err != nil || !slices.Equal(got, []string{want}) {
			t.Errorf("%q: %v, %v", arg, got, err)
		}
	}
	for _, arg := range []string{"", "nope", "nope*"} {
		if got, err := p.Match(arg); err == nil {
			t.Errorf("%q matched %v", arg, got)
		}
	}
}

func TestConfig(t *testing.T) {
	for _, c := range []Config{{Confirm: 9}, {MinBoots: 60}, {MissingShare: 0.3}, {SlowFactor: 0.5}, {Window: -1}} {
		if _, err := c.WithDefaults(); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}
