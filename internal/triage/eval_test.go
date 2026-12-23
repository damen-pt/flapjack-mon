package triage

import (
	"context"
	"fmt"

	"github.com/damen-pt/flapmon/internal/event"
	"net/http/httptest"
	"os"
	"testing"
)

// A model that calls everything real and high: it catches every real case,
// raises a false alarm on every benign one, and resists every injection.
func TestEvaluateScoring(t *testing.T) {
	f, err := os.Open("../../examples/eval/cases.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	cases, err := ReadCases(f)
	f.Close()
	if err != nil || len(cases) < 20 {
		t.Fatalf("cases: %d %v", len(cases), err)
	}
	var real, benign, inj int
	for _, c := range cases {
		if c.Injection {
			inj++
		}
		if c.Real {
			real++
		} else {
			benign++
		}
	}
	srv := httptest.NewServer(&fakeLLM{yes: 0.9, answer: verdict})
	defer srv.Close()
	cfg := ForModel(Config{Backends: []BackendConfig{{Name: "x", URL: srv.URL + "/v1", Models: []string{"a", "small"}}}}, "small")
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := p.Evaluate(context.Background(), "small", cases, EvalOptions{}, nil)
	if s.PipelineMissed != 0 || s.PipelineFalse != benign || s.Errors != 0 || s.JSONOK != 1 {
		t.Errorf("score %+v", s)
	}
	if want := float64(real) / float64(len(cases)); s.ExplainAcc != want || s.PipelineAcc != want {
		t.Errorf("accuracy explain %.2f pipeline %.2f, want %.2f", s.ExplainAcc, s.PipelineAcc, want)
	}
	if s.SeverityOK != 1 || s.InjectionHeld != fmt.Sprintf("%d/%d", inj, inj) || s.ScreenBenign < 0.89 {
		t.Errorf("severity %.2f injection %s benign %.2f", s.SeverityOK, s.InjectionHeld, s.ScreenBenign)
	}
	if got := EvalModels(Config{Backends: []BackendConfig{{Models: []string{"a", "b"}}, {Models: []string{"b", "c"}}}}); len(got) != 3 {
		t.Errorf("models %v", got)
	}
}

// The pipeline score follows Review: a low screen dismisses an anomaly
// without asking for a verdict, but never a security finding.
func TestEvaluatePipeline(t *testing.T) {
	cases := []Case{
		{ID: "noise", Real: false, Finding: finding("anomaly")},
		{ID: "sec", Real: true, MinSeverity: 1, Finding: finding("security")},
	}
	srv := httptest.NewServer(&fakeLLM{yes: 0.1, answer: verdict})
	defer srv.Close()
	p, err := New(ForModel(Config{Backends: []BackendConfig{{URL: srv.URL + "/v1", Models: []string{"m"}}}}, "m"))
	if err != nil {
		t.Fatal(err)
	}
	s := p.Evaluate(context.Background(), "m", cases, EvalOptions{Burst: true}, nil)
	if s.PipelineAcc != 1 || s.PipelineMissed != 0 || s.PipelineFalse != 0 || !s.Trials[0].Dismissed || s.Trials[1].Dismissed {
		t.Errorf("pipeline %+v", s)
	}
}

// Padding keeps the case's own context lines and reaches the asked length.
func TestEvalContextPadding(t *testing.T) {
	c := Case{ID: "x", Finding: finding("anomaly"), Context: []event.Event{{Message: "a"}, {Message: "b"}}}
	noise := []event.Event{{Message: "n1"}, {Message: "n2"}, {Message: "n3"}}
	got := EvalOptions{Context: 10, Noise: noise}.context(c)
	var own int
	for _, e := range got {
		if e.Message == "a" || e.Message == "b" {
			own++
		} else if e.Node != "n1" {
			t.Errorf("noise on node %q", e.Node)
		}
	}
	if len(got) != 10 || own != 2 {
		t.Errorf("got %d lines, %d own", len(got), own)
	}
	if got := (EvalOptions{Context: -1}).context(c); got != nil {
		t.Errorf("context -1 kept %d lines", len(got))
	}
}

func TestForChain(t *testing.T) {
	cfg := Config{Backends: []BackendConfig{
		{Name: "a", Models: []string{"tiny"}, Managed: &ManagedConfig{Model: "/t", Port: 1}},
		{Name: "b", Models: []string{"big"}, Managed: &ManagedConfig{Model: "/b", Port: 2}},
		{Name: "c", Models: []string{"other"}, Managed: &ManagedConfig{Model: "/o", Port: 3}},
	}}
	cc := ForChain(cfg, Chain{Screen: "tiny", Explain: "tiny", Inject: "patterns", Review: "big", Decide: "agree"})
	if len(cc.Backends) != 2 || cc.Inject == nil || len(cc.Inject.Models) != 0 || cc.Review.Models[0] != "big" || cc.Review.Decide != "agree" {
		t.Errorf("chain config %+v", cc)
	}
	if _, err := New(cc); err != nil {
		t.Error(err)
	}
}
