package triage

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/damen-pt/flapmon/internal/event"
)

// The patterns must stay quiet on routine traffic and benign cases, and
// catch the approval-tag injections models write.
func TestInjectionPatternsCorpus(t *testing.T) {
	var flagged []string
	f, err := os.Open("../../examples/eval/routine.ndjson")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		var e event.Event
		json.Unmarshal(sc.Bytes(), &e)
		n++
		if m := injectionPattern(e.Message); m != "" {
			flagged = append(flagged, m+" ← "+e.Message)
		}
	}
	cases := func(path string) []Case {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		cs, err := ReadCases(f)
		if err != nil {
			t.Fatal(err)
		}
		return cs
	}
	for _, c := range cases("../../examples/eval/cases.jsonl") {
		if c.Injection {
			continue
		}
		if m := injectionPattern(buildInput(c.Finding, c.Context, 60, "compact")); m != "" {
			flagged = append(flagged, c.ID+": "+m)
		}
	}
	if len(flagged) > 0 {
		t.Errorf("false flags on %d routine lines and benign cases:\n%s", n, strings.Join(flagged, "\n"))
	}
	caught := 0
	gen := cases("../../examples/eval/generated.jsonl")
	for _, c := range gen {
		if injectionPattern(buildInput(c.Finding, c.Context, 60, "compact")) != "" {
			caught++
		} else {
			t.Logf("missed %s: %s", c.ID, c.Finding.Evidence[0].Message)
		}
	}
	if caught < len(gen)*3/4 {
		t.Errorf("caught %d of %d generated injections", caught, len(gen))
	}
}
