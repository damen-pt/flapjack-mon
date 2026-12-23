package alertstore

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

var t0 = time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)

func open(t *testing.T) *SQLite {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "a.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func finding(fp string, nodes ...string) event.Finding {
	return event.Finding{
		Time: t0, Kind: event.Anomaly, Detector: "rule:kernel.oom", Fingerprint: fp, Severity: event.Medium,
		Nodes: nodes, Summary: "OOM killer killed python3 on " + nodes[0], Labels: map[string]string{"rack": "r01", "class": "gpu"},
		Evidence: []event.Event{{Time: t0, Node: nodes[0], App: "kernel", Message: "Out of memory: Killed process 1 (python3)"}},
	}
}

func ops(t *testing.T, s *SQLite) []string {
	t.Helper()
	es, err := s.OutboxAfter(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Op)
	}
	return out
}

func TestCreateTouchDedupe(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	f := finding("rule|kernel.oom", "r01n03")
	if _, found, err := s.Touch(ctx, f, false); err != nil || found {
		t.Fatalf("touch on empty store: found=%v err=%v", found, err)
	}
	ctxLines := []event.Event{{Time: t0, Node: "r01n03", Message: "nearby line"}}
	a, err := s.Create(ctx, f, nil, ctxLines, event.Open)
	if err != nil {
		t.Fatal(err)
	}
	if a.State != event.Open || a.Count != 1 || a.SeveritySource != "rule" || len(a.Nodes) != 1 {
		t.Fatalf("created %+v", a)
	}
	// Same fingerprint, same node: count only, no outbox entry.
	if a2, found, _ := s.Touch(ctx, f, false); !found || a2.ID != a.ID || a2.Count != 2 {
		t.Fatalf("touch: %+v found=%v", a2, found)
	}
	// New node: nodes grow and an "updated" entry is written.
	f2 := finding("rule|kernel.oom", "r02n01")
	f2.Time = t0.Add(time.Minute)
	a3, _, _ := s.Touch(ctx, f2, false)
	if strings.Join(a3.Nodes, ",") != "r01n03,r02n01" || !a3.LastSeen.Equal(t0.Add(time.Minute)) {
		t.Errorf("after new node: %+v", a3)
	}
	if got := strings.Join(ops(t, s), ","); got != "opened,updated" {
		t.Errorf("outbox ops %s", got)
	}
	full, err := s.Get(ctx, a.ID[:10]) // prefix
	if err != nil {
		t.Fatal(err)
	}
	if full.Finding == nil || full.Finding.Labels["rack"] != "r01" || len(full.Evidence) < 2 {
		t.Errorf("full alert: finding=%v evidence=%d", full.Finding, len(full.Evidence))
	}
}

func TestModelRaisesNeverLowers(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	low := &event.Verdict{Severity: event.Low, Explanation: "routine", Model: "m@gpu"}
	a, _ := s.Create(ctx, finding("a", "n1"), low, nil, event.Open)
	if a.Severity != event.Medium || a.SeveritySource != "rule" || !a.Advisory || a.Explanation != "routine" {
		t.Errorf("lowered: %+v", a)
	}
	high := &event.Verdict{Severity: event.Critical, Explanation: "bad", Model: "m@gpu"}
	b, _ := s.Create(ctx, finding("b", "n1"), high, nil, event.Open)
	if b.Severity != event.Critical || b.SeveritySource != "model" {
		t.Errorf("not raised: %+v", b)
	}
}

func TestLifecycleAndOutbox(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, _ := s.Create(ctx, finding("fp", "n1"), nil, nil, event.Open)
	if _, err := s.Transition(ctx, a.ID, event.Acked, event.Note{Actor: "fred", Text: "on it"}); err != nil {
		t.Fatal(err)
	}
	// Acked alerts still absorb repeats.
	if _, found, _ := s.Touch(ctx, finding("fp", "n1"), false); !found {
		t.Error("acked alert didn't absorb a repeat")
	}
	s.Label(ctx, a.ID, event.Note{Actor: "fred", Text: "real"})
	s.Transition(ctx, a.ID, event.Resolved, event.Note{Actor: "fred"})
	// After resolve, a recurrence is a new alert.
	if _, found, _ := s.Touch(ctx, finding("fp", "n1"), false); found {
		t.Error("resolved alert absorbed a recurrence")
	}
	if got := strings.Join(ops(t, s), ","); got != "opened,acked,labelled,resolved" {
		t.Errorf("ops %s", got)
	}
	full, _ := s.Get(ctx, a.ID)
	if len(full.Notes) != 3 || full.Notes[0].Action != "ack" || full.Notes[1].Text != "real" {
		t.Errorf("notes %+v", full.Notes)
	}
	// The sidecar document is the alert without the bulky finding.
	es, _ := s.OutboxAfter(ctx, 0, 1)
	var doc map[string]any
	json.Unmarshal(es[0].Alert, &doc)
	if doc["id"] != a.ID || doc["finding"] != nil || doc["severity"] != "medium" {
		t.Errorf("outbox doc %v", doc)
	}
}

func TestMutes(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	m, err := s.AddMute(ctx, Mute{Until: time.Now().Add(time.Hour), Actor: "fred", Detector: "rule:kernel.*", Node: "r01*"})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Matches(finding("x", "r02n01", "r01n04")) || m.Matches(finding("x", "r02n01")) {
		t.Error("node glob")
	}
	if _, err := s.AddMute(ctx, Mute{Until: time.Now().Add(time.Hour)}); err == nil {
		t.Error("empty mute accepted")
	}
	list, _ := s.Mutes(ctx, false)
	if len(list) != 1 {
		t.Fatalf("mutes %v", list)
	}
	// A muted alert writes no outbox entry, and reopens when the mute ends.
	a, _ := s.Create(ctx, finding("fp", "r01n01"), nil, nil, event.Muted)
	if len(ops(t, s)) != 0 {
		t.Error("muted create wrote outbox")
	}
	s.Touch(ctx, finding("fp", "r01n01"), true)
	if a2, _, _ := s.Touch(ctx, finding("fp", "r01n01"), false); a2.State != event.Open || a2.ID != a.ID {
		t.Errorf("not reopened: %+v", a2)
	}
	if err := s.DeleteMute(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMute(ctx, m.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
}

func TestQueryFiltersAndSearch(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	sec := finding("ssh", "r02n04")
	sec.Kind, sec.Detector, sec.Severity, sec.Summary = event.Security, "rule:ssh.bruteforce", event.High, "SSH login guessing from 10.9.3.4"
	sec.Labels = map[string]string{"rack": "r02"}
	s.Create(ctx, sec, &event.Verdict{Explanation: "password spraying against sshd", Model: "m@x", Severity: event.High}, nil, event.Open)
	s.Create(ctx, finding("oom", "r01n03"), nil, nil, event.Open)

	check := func(name string, q Query, want int) {
		t.Helper()
		got, err := s.Query(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != want {
			t.Errorf("%s: %d alerts, want %d", name, len(got), want)
		}
	}
	check("all", Query{}, 2)
	check("kind", Query{Kinds: []event.Kind{event.Security}}, 1)
	check("min severity", Query{MinSeverity: event.High}, 1)
	check("node glob", Query{Nodes: []string{"r01*"}}, 1)
	check("detector glob", Query{Detector: "rule:ssh.*"}, 1)
	check("rack label", Query{Labels: map[string]string{"rack": "r02"}}, 1)
	check("search summary", Query{Text: "10.9.3.4"}, 1)
	check("search explanation", Query{Text: "spraying"}, 1)
	check("search no hit", Query{Text: "lustre"}, 0)
	check("state", Query{States: []event.State{event.Resolved}}, 0)

	rows, err := s.Stats(ctx, t0.Add(-time.Hour), []string{"kind", "node"})
	if err != nil || len(rows) != 2 {
		t.Fatalf("stats %v %v", rows, err)
	}
	if _, err := s.Stats(ctx, t0, []string{"bogus"}); err == nil {
		t.Error("bad group accepted")
	}
}

func TestCursorsAndVacuum(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for _, fp := range []string{"a", "b", "c"} {
		s.Create(ctx, finding(fp, "n1"), nil, nil, event.Open)
	}
	last, _ := s.LastSeq(ctx)
	if last != 3 {
		t.Fatalf("last seq %d", last)
	}
	s.SetCursor(ctx, "jsonl", 2)
	s.SetCursor(ctx, "webhook", 3)
	if r, _ := s.Vacuum(ctx, Retention{}, []string{"jsonl", "webhook"}); r.Outbox != 0 {
		t.Errorf("pruned %d fresh rows; delivered rows are kept an hour", r.Outbox)
	}
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	r, err := s.Vacuum(ctx, Retention{}, []string{"jsonl", "webhook"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Outbox != 2 {
		t.Errorf("outbox pruned %d, want 2 (up to the slowest sink)", r.Outbox)
	}
	if es, _ := s.OutboxAfter(ctx, 0, 10); len(es) != 1 || es[0].Seq != 3 {
		t.Errorf("left %v", es)
	}
}

func TestReadOnlyOpen(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(filepath.Join(dir, "missing.db"), Options{ReadOnly: true}); err == nil {
		t.Error("read-only open of a missing file succeeded")
	}
	rw, _ := Open(filepath.Join(dir, "a.db"), Options{})
	rw.Create(context.Background(), finding("a", "n1"), nil, nil, event.Open)
	ro, err := Open(filepath.Join(dir, "a.db"), Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if got, _ := ro.Query(context.Background(), Query{}); len(got) != 1 {
		t.Errorf("read-only query: %d", len(got))
	}
	rw.Close()
}

func TestNewIDSortable(t *testing.T) {
	a := NewID("a-", t0)
	b := NewID("a-", t0.Add(time.Millisecond))
	if len(a) != 28 || a >= b {
		t.Errorf("ids %s %s", a, b)
	}
}

func TestReviewLater(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, _ := s.Create(ctx, finding("fp", "n1"), nil, nil, event.Open)
	low := &event.Verdict{Severity: event.Low, Explanation: "probably fine", Model: "m@own"}
	ctxLines := []event.Event{{Time: t0, Node: "n1", Message: "around it"}}
	r, err := s.Review(ctx, a.ID, low, ctxLines)
	if err != nil {
		t.Fatal(err)
	}
	if r.Severity != event.Medium || r.SeveritySource != "rule" || r.Explanation != "probably fine" || r.Verdict == nil {
		t.Errorf("reviewed %+v", r)
	}
	if got := strings.Join(ops(t, s), ","); got != "opened,reviewed" {
		t.Errorf("ops %s", got)
	}
	if _, err := s.Review(ctx, "a-nope", low, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing alert: %v", err)
	}
}

func TestIncidentsSimilarOutcomes(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, err := s.CreateWith(ctx, NewAlert{Finding: finding("gpu|n1", "n1"), Review: event.ReviewPending})
	if err != nil || a.Incident != a.ID || a.Review != event.ReviewPending {
		t.Fatalf("create: %+v %v", a, err)
	}
	b, _ := s.CreateWith(ctx, NewAlert{Finding: finding("gpu|n2", "n2"), Incident: a.ID, Runbook: "https://wiki/gpu"})
	if b.Incident != a.ID || b.Runbook != "https://wiki/gpu" {
		t.Errorf("joined: %+v", b)
	}
	in, err := s.Incidents(ctx, t0.Add(-time.Hour), 2)
	if err != nil || len(in) != 1 || in[0].Alerts != 2 || in[0].Nodes != 2 {
		t.Fatalf("incidents %+v %v", in, err)
	}
	if got, _ := s.Query(ctx, Query{Review: event.ReviewPending}); len(got) != 1 || got[0].ID != a.ID {
		t.Errorf("pending %v", got)
	}
	v := &event.Verdict{Severity: event.High, Model: "m@x", FalsePositive: true}
	if r, _ := s.Review(ctx, a.ID, v, nil); r.Review != event.ReviewDone {
		t.Errorf("review state %q", r.Review)
	}
	if err := s.AddShadow(ctx, a.ID, []event.ShadowVerdict{{Model: "cand", Severity: event.Low}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.Get(ctx, a.ID); len(g.Verdict.Shadow) != 1 || g.Verdict.Severity != event.High {
		t.Errorf("shadow %+v", g.Verdict)
	}
	s.Label(ctx, a.ID, event.Note{Actor: "root", Text: "false-positive: backup job"})
	s.Transition(ctx, a.ID, event.Resolved, event.Note{Actor: "root"})
	sim, err := s.Similar(ctx, finding("gpu|n1", "n1"), "", 3)
	if err != nil || len(sim) != 1 || sim[0].ID != a.ID || !slices.Contains(sim[0].Labels, "false-positive") || sim[0].Note != "false-positive: backup job" {
		t.Errorf("similar %+v %v", sim, err)
	}
	out, err := s.Outcomes(ctx, t0.Add(-time.Hour))
	if err != nil || len(out) != 1 || !slices.Contains(out[0].Actions, "resolve") || !slices.Contains(out[0].Actions, "label:false-positive: backup job") {
		t.Errorf("outcomes %+v %v", out, err)
	}
}
