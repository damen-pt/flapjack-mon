package alertstore

import (
	"testing"

	"github.com/damen-pt/flapmon/internal/event"
)

func TestScore(t *testing.T) {
	v := func(fp bool) *event.Verdict {
		return &event.Verdict{Model: "tiny@halo", FalsePositive: fp, ScreenModel: "tiny@halo", Screen: map[bool]float64{true: 0.1, false: 0.9}[fp],
			Shadow: []event.ShadowVerdict{{Model: "cand", FalsePositive: !fp}}}
	}
	outs := []Outcome{
		{Verdict: v(false), Actions: []string{"ack"}},                         // kept, real
		{Verdict: v(true), Actions: []string{"label:real: it was"}},           // missed
		{Verdict: v(false), Actions: []string{"ack", "label:false-positive"}}, // kept noise (label wins)
		{Verdict: v(true), Actions: []string{"label:benign"}},                 // caught
		{Verdict: v(true), Actions: []string{"mute"}},                         // unknown: skipped
	}
	byKey := map[string]ModelScore{}
	for _, s := range Score(outs) {
		byKey[s.Role+"/"+s.Model] = s
	}
	got := byKey["verdict/tiny"]
	if got.Labelled != 4 || got.Kept != 1 || got.Missed != 1 || got.Noisy != 1 || got.Caught != 1 || got.MissRate != 0.5 {
		t.Errorf("verdict %+v", got)
	}
	if s := byKey["shadow/cand"]; s.Missed != 1 || s.Kept != 1 {
		t.Errorf("shadow %+v", s)
	}
	if _, ok := byKey["screen/tiny"]; !ok {
		t.Error("no screen row")
	}
}
