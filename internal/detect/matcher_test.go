package detect

import (
	"bufio"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/damen-pt/flapmon/internal/match"
	"github.com/damen-pt/flapmon/internal/parse"
)

// allPatterns lists every built-in message pattern.
func allPatterns(t testing.TB) []string {
	var out []string
	var rules []Rule
	var trends []Trend
	var seqs []Sequence
	for _, x := range []struct {
		b []byte
		v any
	}{{builtinRules, &rules}, {builtinTrends, &trends}, {builtinSequences, &seqs}} {
		if err := json.Unmarshal(x.b, x.v); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range rules {
		out = append(out, r.Match)
		if r.Not != "" {
			out = append(out, r.Not)
		}
	}
	for _, tr := range trends {
		out = append(out, tr.Match)
	}
	for _, s := range seqs {
		for _, st := range s.Steps {
			out = append(out, st.Match)
		}
	}
	for _, p := range []*match.Pattern{slurmAlloc, slurmAllocAlt, slurmUser, slurmLaunch, slurmDone, slurmStepDone, sshAccepted} {
		out = append(out, p.String())
	}
	return out
}

// TestPrefilterSameResults checks the prefilter against plain regexp on
// every built-in pattern, over examples/sample.log and case-changed copies
// of its lines, plus any file named by MATCH_CORPUS (a real journal).
func TestPrefilterSameResults(t *testing.T) {
	var msgs []string
	for _, path := range []string{"../../examples/sample.log", os.Getenv("MATCH_CORPUS")} {
		if path == "" {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			m := parse.Line(sc.Text(), "file", t0).Message
			msgs = append(msgs, m)
			if path == "../../examples/sample.log" {
				msgs = append(msgs, strings.ToUpper(m), strings.ToLower(m), strings.ReplaceAll(m, "k", "K"))
			}
		}
		f.Close()
	}
	filtered, hits := 0, 0
	for _, expr := range allPatterns(t) {
		re, p := regexp.MustCompile(expr), match.MustCompile(expr)
		pass := 0
		for _, m := range msgs {
			want := re.FindStringSubmatch(m)
			got := p.FindStringSubmatch(m)
			if (want == nil) != (got == nil) || strings.Join(want, "\x00") != strings.Join(got, "\x00") {
				t.Fatalf("%s on %q: regexp %q, filtered %q", expr, m, want, got)
			}
			if !p.May(m) {
				filtered++
			} else {
				pass++
			}
			if want != nil {
				hits++
			}
		}
		if testing.Verbose() && pass*20 > len(msgs) {
			t.Logf("%5.1f%% of lines pass %q (prefilter %q)", 100*float64(pass)/float64(len(msgs)), expr, p.Literals())
		}
	}
	t.Logf("%d patterns × %d lines: %d matches, %d regex runs skipped", len(allPatterns(t)), len(msgs), hits, filtered)
}
