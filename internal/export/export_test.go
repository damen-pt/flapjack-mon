package export

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/activity"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
)

var t0 = time.Date(2026, 12, 18, 9, 0, 0, 123e6, time.UTC)

func TestRow(t *testing.T) {
	e := &event.Event{Time: t0, Received: t0.Add(time.Second), Node: "r1n01", Source: "fjlab", App: "sshd", PID: 7,
		Message: "Accepted publickey for alice", Labels: map[string]string{"class": "compute", "cluster": "fjlab"},
		Fields: map[string]any{"_UID": "0", "n": json.Number("3"), activity.FieldActor: "alice", activity.FieldSession: "r1n01:4", "flapmon.rule": "ssh.root"}}
	r := Row("default", e)
	if r.Cluster != "fjlab" || r.Time != "2026-12-18 09:00:00.123" || r.Actor != "alice" || r.Session != "r1n01:4" || r.Rule != "ssh.root" {
		t.Errorf("row: %+v", r)
	}
	if len(r.Fields) != 2 || r.Fields["n"] != "3" || r.Fields["_UID"] != "0" {
		t.Errorf("fields: %v (tags must not repeat there)", r.Fields)
	}
	// The same line twice has the same id; a different line doesn't.
	if Row("x", e).EventID != r.EventID {
		t.Error("id not stable")
	}
	e2 := *e
	e2.Message += "!"
	if Row("x", &e2).EventID == r.EventID {
		t.Error("id ignores the message")
	}
	// No labels: the daemon's cluster, and empty maps rather than null.
	b, _ := json.Marshal(Row("default", &event.Event{Time: t0, Node: "n"}))
	if !strings.Contains(string(b), `"cluster":"default"`) || !strings.Contains(string(b), `"labels":{}`) || !strings.Contains(string(b), `"fields":{}`) {
		t.Errorf("empty row: %s", b)
	}
	b, _ = json.Marshal(SummaryRow("c", activity.Summary{Kind: "job", Key: "4", Start: t0, End: t0}))
	for _, want := range []string{`"nodes":[]`, `"commands":[]`, `"apps":{}`, `"rules":{}`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("summary row lacks %s: %s", want, b)
		}
	}
}

type memExporter struct{ got chan module.Record }

func (m *memExporter) Name() string { return "mem" }
func (m *memExporter) Export(_ context.Context, recs []module.Record) error {
	for _, r := range recs {
		m.got <- r
	}
	return nil
}

func TestRunnerAndJSONL(t *testing.T) {
	dir := t.TempDir()
	mem := &memExporter{got: make(chan module.Record, 10)}
	module.Exporters.Register("mem-test", func(json.RawMessage, module.Env) (module.Exporter, error) { return mem, nil })
	r, err := New(Config{Cluster: "c", To: []json.RawMessage{json.RawMessage(`{"type":"mem-test"}`),
		json.RawMessage(`{"type":"jsonl","dir":"` + dir + `"}`)}}, module.Env{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	r.Start(ctx)
	r.Event(&event.Event{Time: t0, Node: "a", Message: "x"})
	r.Activity(activity.Summary{Kind: "session", Key: "a:1", Start: t0, End: t0})
	stop()
	r.Wait()
	if len(mem.got) != 2 {
		t.Fatalf("mem got %d", len(mem.got))
	}
	first := <-mem.got
	if first.Kind != "event" || first.Key != "a" {
		t.Errorf("record: %+v", first)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*", "*.jsonl"))
	if len(files) != 2 {
		t.Fatalf("jsonl files: %v", files)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if strings.Count(string(b), "\n") != 1 {
			t.Errorf("%s: %q", f, b)
		}
	}
	if s := r.Stats(); s[0].Sent != 2 || s[0].Dropped != 0 {
		t.Errorf("stats: %+v", s)
	}
}
