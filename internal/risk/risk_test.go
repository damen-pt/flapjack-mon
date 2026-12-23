package risk

import (
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

var t0 = time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)

func ev(at time.Duration, node, class, actor string) *event.Event {
	e := &event.Event{Time: t0.Add(at), Received: t0.Add(at), Node: node, Labels: map[string]string{"class": class}}
	if actor != "" {
		e.SetField("activity.actor", actor)
	}
	return e
}

func fnd(det string, sev event.Level) event.Finding {
	return event.Finding{Kind: event.Security, Detector: det, Severity: sev}
}

func TestBreadthOverRepetition(t *testing.T) {
	s, _ := New(Config{})
	// bob: the same low finding fifty times on one node.
	for i := range 50 {
		s.Observe(ev(time.Duration(i)*time.Minute, "login01", "login", "bob"), fnd("rule:access.denied", event.Low))
	}
	// alice: four different medium findings on two nodes.
	for i, d := range []string{"rule:sudo.failure", "rule:access.denied", "rule:audit.auth_failure", "logins"} {
		node := "login01"
		if i%2 == 1 {
			node = "r1n01"
		}
		s.Observe(ev(time.Duration(i)*time.Minute, node, "compute", "alice"), fnd(d, event.Medium))
	}
	r := s.Reports(t0.Add(time.Hour), 24)
	if len(r) != 2 || r[0].Actor != "alice" || r[0].Score != 12 || r[1].Score != 4 {
		t.Fatalf("reports %+v", r)
	}
	if r[0].Level != "medium" || r[1].Level != "" {
		t.Errorf("levels %q %q", r[0].Level, r[1].Level)
	}
}

func TestEscalatesOncePerLevel(t *testing.T) {
	s, _ := New(Config{})
	var raised []*event.Finding
	add := func(at time.Duration, node, class, det string, sev event.Level) float64 {
		w, f := s.Observe(ev(at, node, class, "alice"), fnd(det, sev))
		if f != nil {
			raised = append(raised, f)
		}
		return w
	}
	add(0, "login01", "login", "rule:sudo.failure", event.Medium)                            // 3
	add(time.Minute, "login01", "login", "rule:sudo.failure", event.Medium)                  // 3×2 = 6
	if w := add(2*time.Minute, "fj-head", "head", "rule:access.denied", event.Low); w != 3 { // 1×3 on the head
		t.Errorf("sensitive weight %v", w)
	}
	add(3*time.Minute, "fj-head", "head", "rule:access.denied", event.Low)            // head group 6: total 12, medium
	add(4*time.Minute, "fj-head", "head", "rule:access.denied", event.Low)            // still medium: no new alert
	add(5*time.Minute, "login01", "login", "rule:privilege.setuid_crash", event.High) // +8: 21.75
	if len(raised) != 1 {
		t.Fatalf("raised %d before the setuid shell, want 1 (medium)", len(raised))
	}
	add(6*time.Minute, "login01", "login", "rule:audit.setuid_exec", event.High) // +8: 29.75, high
	if len(raised) != 2 {
		t.Fatalf("raised %d findings, want medium then high", len(raised))
	}
	if raised[0].Severity != event.Medium || raised[1].Severity != event.High ||
		raised[1].Fingerprint != "risk|alice|high" || raised[1].Labels["actor"] != "alice" {
		t.Errorf("raised %+v / %+v", raised[0], raised[1])
	}
	sum := raised[1].Summary
	for _, want := range []string{"alice: risk ", "2 nodes including fj-head", "access.denied×3", "sudo.failure×2", "privilege.setuid_crash"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary %q lacks %q", sum, want)
		}
	}
	// Its own findings and other kinds don't count.
	if w, f := s.Observe(ev(6*time.Minute, "login01", "login", "alice"), event.Finding{Kind: event.Security, Detector: "risk", Severity: event.High}); w != 0 || f != nil {
		t.Error("scored its own finding")
	}
	if w, _ := s.Observe(ev(6*time.Minute, "login01", "login", "alice"), event.Finding{Kind: event.Anomaly, Detector: "x", Severity: event.High}); w != 0 {
		t.Error("scored an anomaly")
	}
	// The window passes: the score decays and a new streak alerts again.
	s.Tick(t0.Add(7 * time.Hour))
	if r := s.Reports(t0.Add(7*time.Hour), 24); len(r) != 1 || r[0].Score != 0 {
		t.Fatalf("after the window %+v", r)
	}
	raised = nil
	add(7*time.Hour, "login01", "login", "rule:privilege.setuid_crash", event.High)
	add(7*time.Hour+time.Minute, "login01", "login", "rule:audit.setuid_exec", event.High)
	if len(raised) != 1 || raised[0].Severity != event.Medium {
		t.Errorf("new streak raised %v", raised)
	}
}

func TestActorAndIgnore(t *testing.T) {
	s, _ := New(Config{Ignore: []string{"slurm"}, Window: units.Duration(time.Hour)})
	e := ev(0, "fj-head", "head", "")
	e.SetField("user", "alice") // a refused login: no session, the rule captured the user
	if w, _ := s.Observe(e, fnd("rule:access.denied", event.Low)); w != 3 {
		t.Errorf("weight %v from captured user", w)
	}
	if e.Get(Field) != "3.00" || e.Get(ActorField) != "alice" {
		t.Errorf("event marked %q %q", e.Get(Field), e.Get(ActorField))
	}
	if w, _ := s.Observe(ev(0, "r1n01", "compute", "slurm"), fnd("rule:x", event.High)); w != 0 {
		t.Error("ignored actor scored")
	}
	if w, _ := s.Observe(ev(0, "r1n01", "compute", ""), fnd("rule:x", event.High)); w != 0 {
		t.Error("finding without a user scored")
	}
	b, err := s.Save()
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := New(Config{})
	if err := s2.Load(b); err != nil {
		t.Fatal(err)
	}
	if r := s2.Reports(t0, 3); len(r) != 1 || r[0].Actor != "alice" || r[0].Hours[2] != 3 || r[0].Sensitive[0] != "fj-head" {
		t.Errorf("restored %+v", r)
	}
}
