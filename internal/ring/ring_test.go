package ring

import (
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

func ev(node string, t time.Time, msg string) event.Event {
	return event.Event{Node: node, Time: t, Received: t, Message: msg}
}

func TestRetainByAge(t *testing.T) {
	r := New(Config{Retain: units.Duration(30 * time.Minute)})
	t0 := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	for i := range 60 {
		at := t0.Add(time.Duration(i) * time.Minute)
		r.Add(ev("n1", at, "x"), at)
	}
	got := r.Around("n1", t0.Add(59*time.Minute), 2*time.Hour, 0, nil)
	if len(got) != 31 || !got[0].Time.Equal(t0.Add(29*time.Minute)) {
		t.Errorf("kept %d, first %v", len(got), got[0].Time)
	}
	if r.Stats().Truncated != 0 {
		t.Error("age expiry counted as truncation")
	}
}

func TestSizeCapEvictsOldestAcrossNodes(t *testing.T) {
	r := New(Config{Retain: units.Duration(time.Hour), MaxBytes: 20 * 1024})
	t0 := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	big := strings.Repeat("x", 1000)
	for i := range 100 {
		at := t0.Add(time.Duration(i) * time.Second)
		node := []string{"a", "b"}[i%2]
		r.Add(ev(node, at, big), at)
	}
	s := r.Stats()
	if s.Bytes > 20*1024 || s.Truncated == 0 || s.Events == 0 {
		t.Fatalf("stats %+v", s)
	}
	// The newest events survive on both nodes.
	if len(r.Around("a", t0.Add(98*time.Second), time.Second, 0, nil)) == 0 ||
		len(r.Around("b", t0.Add(99*time.Second), time.Second, 0, nil)) == 0 {
		t.Error("newest events evicted")
	}
}

func TestAroundPrefersAndLimits(t *testing.T) {
	r := New(Config{})
	t0 := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	for i := range 20 {
		at := t0.Add(time.Duration(i) * time.Second)
		e := ev("n1", at, "noise")
		if i == 0 {
			e.TemplateID, e.Message = "T", "the one we want"
		}
		r.Add(e, at)
	}
	got := r.Around("n1", t0.Add(10*time.Second), time.Minute, 3, func(e *event.Event) bool { return e.TemplateID == "T" })
	if len(got) != 3 || got[0].Message != "the one we want" {
		t.Errorf("got %v", got)
	}
}
