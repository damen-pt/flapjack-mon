package main

import (
	"slices"
	"testing"
)

func words(cs []candidate) []string {
	var w []string
	for _, c := range cs {
		w = append(w, c.word)
	}
	return w
}

func TestComplete(t *testing.T) {
	for _, tc := range []struct {
		in      []string
		want    []string // all of these, in this order where it matters
		exact   bool
		notWant []string
	}{
		{in: []string{"al"}, want: []string{"alerts"}, exact: true},
		{in: []string{"alerts", "s"}, want: []string{"show", "search", "stats"}, exact: true},
		{in: []string{"config", ""}, want: []string{"default", "check"}, exact: true},
		{in: []string{"completion", ""}, want: []string{"bash", "zsh", "fish"}, exact: true},
		{in: []string{"alerts", "stats", "--b"}, want: []string{"--by"}, exact: true},
		{in: []string{"alerts", "stats", "-"}, want: []string{"--by", "-o"}, notWant: []string{"--o"}},
		{in: []string{"alerts", "--severity", "h"}, want: []string{"high"}, exact: true},
		{in: []string{"alerts", "label", "a-1", ""}, want: []string{"real", "false-positive", "expected", "duplicate"}, exact: true},
		{in: []string{"replay", ""}, want: []string{":file"}, exact: true},
		{in: []string{"replay", "--config", ""}, want: []string{":file"}, exact: true},
		{in: []string{"eval", ""}, want: []string{"gen"}, exact: true},
		{in: []string{"eval", "ex"}, want: []string{":file"}, exact: true}, // a path, not "gen"
		{in: []string{"ask", "--model", "m", ""}, exact: true},
		{in: []string{"risk", "--all", ""}, exact: true}, // a bool flag takes no value
		{in: []string{"__c"}, exact: true},               // hidden
		{in: []string{""}, want: []string{"run", "alerts", "completion"}, notWant: []string{"__complete"}},
	} {
		got := words(complete(tc.in))
		if tc.exact && !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
		for _, w := range tc.want {
			if !slices.Contains(got, w) {
				t.Errorf("%q: %q missing from %q", tc.in, w, got)
			}
		}
		for _, w := range tc.notWant {
			if slices.Contains(got, w) {
				t.Errorf("%q: %q in %q", tc.in, w, got)
			}
		}
	}
	if introspecting {
		t.Error("left introspecting on")
	}
}
