package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/learn"
)

// learnFixture makes a state directory with a learned class and returns its
// config.
func learnFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	s, err := learn.OpenStore(learn.Path(dir), false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)
	for i := range 6 {
		b := learn.Boot{ID: fmt.Sprintf("b-%02d", i), Class: "compute", Node: fmt.Sprintf("n%d", i%3), Start: at, End: at, State: learn.Complete,
			Learned: true, Startup: 60, Items: map[string]int{"aaa111": 1, "aaa222": 1, "unit:slurmd.service:start": 1}}
		infos := []learn.ItemInfo{{ID: "aaa111", App: "app", Text: "hello", Seen: at}, {ID: "aaa222", App: "app", Text: "bad", Severity: "err", Seen: at},
			{ID: "unit:slurmd.service:start", App: "systemd", Text: "Started Slurm.", Seen: at}}
		if err := s.AddBoot(b, infos, 50); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(dir, "flapmon.json")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"state_dir": %q, "sources": [], "detectors": [], "sinks": []}`, dir), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FLAPMON_CONFIG", cfg)
	t.Setenv("USER", "alice")
	return cfg
}

// output runs a command and returns what it printed.
func output(t *testing.T, fn func([]string) error, args ...string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	err = fn(args)
	w.Close()
	return <-done, err
}

func TestLearnCommands(t *testing.T) {
	learnFixture(t)
	want := func(fn func([]string) error, args []string, parts ...string) {
		t.Helper()
		got, err := output(t, fn, args...)
		if err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		for _, p := range parts {
			if !strings.Contains(got, p) {
				t.Errorf("%q lacks %q:\n%s", args, p, got)
			}
		}
	}
	want(cmdLearn, []string{"-o", "table"}, "compute", "ready")
	want(cmdLearnShow, []string{"compute", "-o", "table"}, "Errors learned as normal", "aaa222", "2 other items look normal")
	want(cmdLearnBoots, []string{"--node", "n1", "-o", "table"}, "b-04", "b-01", "nothing unusual")
	want(cmdLearnMark, []string{"compute", "required", "unit:*", "-m", "must run"}, "unit:slurmd.service:start is required")
	want(cmdLearnMark, []string{"compute", "expected", "rule:audit.setuid_exec"}, "rule:audit.setuid_exec is expected")
	want(cmdLearnNote, []string{"compute", "diskless", "nodes"})
	want(cmdLearnShow, []string{"compute", "-o", "table"}, "diskless nodes", "must run", "rule:audit.setuid_exec")
	want(cmdLearnForget, []string{"compute", "aaa222"}, "forgot 1")
	want(setLearned("learn exclude", false), []string{"b-05"}, "out of the baseline")
	want(cmdLearn, []string{"-o", "json"}, `"boots": 5`, `"by": "alice"`)

	for _, tc := range []struct {
		fn   func([]string) error
		args []string
		err  string
	}{
		{cmdLearn, []string{"shwo"}, "unknown learn command"},
		{cmdLearnShow, []string{"gpu"}, "there are compute"},
		{cmdLearnMark, []string{"compute", "maybe", "aaa111"}, "unknown mark"},
		{cmdLearnMark, []string{"compute", "watch", "zzz"}, "not found"},
		{cmdLearnForget, []string{"compute"}, "or --all"},
		{cmdLearnForget, []string{"compute", "aaa111", "--all"}, "or --all"},
	} {
		if _, err := output(t, tc.fn, tc.args...); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%q: %v, want %q", tc.args, err, tc.err)
		}
	}
}

func TestLearnEdit(t *testing.T) {
	learnFixture(t)
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "sed -i.bak -e 's/^auto\\( .*aaa111\\)/watch\\1/'")
	if got, err := output(t, cmdLearnEdit, "compute"); err != nil || !strings.Contains(got, "1 items changed") {
		t.Fatalf("%q, %v", got, err)
	}
	if got, _ := output(t, cmdLearnExport, "compute"); !strings.Contains(got, "watch     always    6/6  aaa111") {
		t.Errorf("not marked:\n%s", got)
	}
	t.Setenv("EDITOR", "true")
	if got, err := output(t, cmdLearnEdit, "compute"); err != nil || !strings.Contains(got, "no changes") {
		t.Errorf("%q, %v", got, err)
	}
	t.Setenv("EDITOR", "no-such-editor")
	if _, err := output(t, cmdLearnEdit, "compute"); err == nil || !strings.Contains(err.Error(), "learn export compute") {
		t.Errorf("%v", err)
	}
}

func TestLearnCompletion(t *testing.T) {
	learnFixture(t)
	for _, tc := range []struct{ in, want []string }{
		{[]string{"learn", "f"}, []string{"forget", "freeze"}},
		{[]string{"learn", "show", ""}, []string{"compute"}},
		{[]string{"learn", "mark", "compute", ""}, []string{"auto", "expected", "required", "watch"}},
		{[]string{"learn", "mark", "compute", "watch", "u"}, []string{"unit:slurmd.service:start"}},
		{[]string{"learn", "forget", "compute", "aaa1"}, []string{"aaa111"}},
		{[]string{"learn", "exclude", "b-00"}, []string{"b-00"}},
		{[]string{"learn", "import", ""}, []string{":file"}},
	} {
		if got := words(complete(tc.in)); !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
	}
}
