package alertstore

import (
	"slices"
	"strings"
)

// Labels admins use for "this needed attention" and "this was noise".
var (
	RealLabels  = []string{"real", "true-positive", "tp", "confirmed", "incident"}
	NoiseLabels = []string{"false-positive", "false_positive", "fp", "benign", "expected", "noise"}
)

// Truth is what the admins' actions say about an alert: +1 real, -1 noise,
// 0 unknown. Labels win; otherwise an ack or resolve counts as real. A mute
// alone says nothing (it may be maintenance).
func (o Outcome) Truth() int {
	truth := 0
	for _, a := range o.Actions {
		if l, ok := strings.CutPrefix(a, "label:"); ok {
			name, _, _ := strings.Cut(l, ":")
			name = strings.ToLower(strings.TrimSpace(name))
			if slices.Contains(RealLabels, name) {
				return 1
			}
			if slices.Contains(NoiseLabels, name) {
				return -1
			}
		}
		if a == "ack" || a == "resolve" {
			truth = 1
		}
	}
	return truth
}

// ModelScore is one model's record against the admins' verdicts.
type ModelScore struct {
	Model    string  `json:"model"`
	Role     string  `json:"role"` // explain (the stored verdict), screen, shadow
	Labelled int     `json:"labelled"`
	Kept     int     `json:"kept_real"`        // called real, was real
	Missed   int     `json:"missed"`           // called false positive, was real
	Noisy    int     `json:"kept_noise"`       // called real, was noise
	Caught   int     `json:"dismissed_fp"`     // called false positive, was noise
	MissRate float64 `json:"miss_rate"`        // missed / real
	FPRate   float64 `json:"false_alarm_rate"` // kept noise / noise
}

// Score rates every model that answered on labelled alerts.
func Score(outs []Outcome) []ModelScore {
	type key struct{ model, role string }
	acc := map[key]*ModelScore{}
	add := func(model, role string, saidFP bool, truth int) {
		if model == "" || truth == 0 {
			return
		}
		if i := strings.IndexByte(model, '@'); i > 0 && role != "shadow" {
			model = model[:i]
		}
		k := key{model, role}
		s := acc[k]
		if s == nil {
			s = &ModelScore{Model: model, Role: role}
			acc[k] = s
		}
		s.Labelled++
		switch {
		case truth > 0 && !saidFP:
			s.Kept++
		case truth > 0:
			s.Missed++
		case !saidFP:
			s.Noisy++
		default:
			s.Caught++
		}
	}
	for _, o := range outs {
		t := o.Truth()
		v := o.Verdict
		if v == nil || t == 0 {
			continue
		}
		add(v.Model, "verdict", v.FalsePositive, t)
		if v.ScreenModel != "" {
			add(v.ScreenModel, "screen", v.Screen < 0.5, t)
		}
		for _, sv := range v.Shadow {
			if sv.Error == "" {
				add(sv.Model, "shadow", sv.FalsePositive, t)
			}
		}
	}
	var out []ModelScore
	for _, s := range acc {
		if real := s.Kept + s.Missed; real > 0 {
			s.MissRate = float64(s.Missed) / float64(real)
		}
		if noise := s.Noisy + s.Caught; noise > 0 {
			s.FPRate = float64(s.Noisy) / float64(noise)
		}
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b ModelScore) int {
		if c := strings.Compare(a.Role, b.Role); c != 0 {
			return c
		}
		return strings.Compare(a.Model, b.Model)
	})
	return out
}
