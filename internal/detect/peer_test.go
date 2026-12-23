package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
)

// fleet feeds n nodes of class "gpu" the same periodic lines every minute
// from t0 for the given minutes, calling extra(minute, node) for more.
type fleet struct {
	d    module.Detector
	emit func(event.Finding)
	n    int
}

func (f *fleet) line(at time.Time, node, app, tmplID, tmpl, sev string) {
	e := event.Event{Time: at, Received: at, Node: node, App: app, Severity: sev, Message: tmpl,
		Template: tmpl, TemplateID: tmplID, Labels: map[string]string{"class": "gpu"}}
	f.d.Observe(&e, f.emit)
}

func (f *fleet) run(from, to int, extra func(at time.Time, minute int, node string)) {
	for m := from; m < to; m++ {
		at := t0.Add(time.Duration(m) * time.Minute)
		for i := range f.n {
			node := fmt.Sprintf("r01n%02d", i)
			f.line(at, node, "slurmd", "hb", "heartbeat from slurmctld ok", "info")
			if m%10 == i%10 { // a job message that moves between nodes
				f.line(at, node, "slurmd", "job", "launched job step on this node", "info")
			}
			if extra != nil {
				extra(at, m, node)
			}
		}
		f.d.(module.Ticker).Tick(at, f.emit)
	}
}

func TestPeerOutlierRare(t *testing.T) {
	got, emit := collect()
	d := build(t, `{"type":"peer.outlier","learn":"2h"}`)
	f := &fleet{d: d, emit: emit, n: 40}
	f.run(0, 180, nil)
	if len(*got) != 0 {
		t.Fatalf("quiet fleet raised %d: %s", len(*got), (*got)[0].Summary)
	}
	// One node starts logging link errors; it fires once, for that node.
	f.run(180, 240, func(at time.Time, m int, node string) {
		if node == "r01n07" {
			f.line(at, node, "kernel", "lnk", "mlx5_core link down on port <NUM>", "err")
		}
	})
	if len(*got) != 1 {
		t.Fatalf("want 1 finding, got %d: %v", len(*got), summaries(*got))
	}
	fd := (*got)[0]
	if fd.Nodes[0] != "r01n07" || fd.Severity != event.Medium || !strings.Contains(fd.Summary, "Only r01n07 of 40 active gpu nodes") ||
		len(fd.Evidence) != 1 || fd.Evidence[0].Node != "r01n07" {
		t.Errorf("finding: %+v", fd)
	}
	// A second node logging it is reported too, under the same fingerprint.
	f.run(240, 250, func(at time.Time, m int, node string) {
		if node == "r01n07" || node == "r01n30" {
			f.line(at, node, "kernel", "lnk", "mlx5_core link down on port <NUM>", "err")
		}
	})
	if len(*got) != 2 || (*got)[1].Fingerprint != fd.Fingerprint || len((*got)[1].Nodes) != 2 || (*got)[1].Evidence[0].Node != "r01n30" {
		t.Errorf("second node: %v", summaries(*got))
	}
}

func TestPeerOutlierQuietCases(t *testing.T) {
	got, emit := collect()
	d := build(t, `{"type":"peer.outlier","learn":"1h"}`)
	f := &fleet{d: d, emit: emit, n: 40}
	f.run(0, 300, func(at time.Time, m int, node string) {
		// A cluster-wide wave reaches nodes over two minutes: not rare.
		if m == 200 && node < "r01n20" || m == 201 && node >= "r01n20" {
			f.line(at, node, "kernel", "nfs", "nfs server storage01 not responding", "warning")
		}
		// Rule matches are left to the rule.
		if m == 150 && node == "r01n03" {
			e := event.Event{Time: at, Received: at, Node: node, App: "kernel", Message: "Xid 79", Template: "NVRM Xid <*>",
				TemplateID: "xid", Labels: map[string]string{"class": "gpu"}, Fields: map[string]any{RuleField: "gpu.xid"}}
			d.Observe(&e, emit)
		}
		// Single-word templates are too vague.
		if m == 160 && node == "r01n04" {
			f.line(at, node, "kernel", "one", "<NUM> hello", "info")
		}
	})
	if len(*got) != 0 {
		t.Errorf("want none, got %v", summaries(*got))
	}

	// A small class isn't compared.
	got, emit = collect()
	d = build(t, `{"type":"peer.outlier","learn":"1h"}`)
	f = &fleet{d: d, emit: emit, n: 5}
	f.run(0, 120, func(at time.Time, m int, node string) {
		if m > 90 && node == "r01n01" {
			f.line(at, node, "kernel", "lnk", "mlx5_core link down on port <NUM>", "err")
		}
	})
	if len(*got) != 0 {
		t.Errorf("small class: %v", summaries(*got))
	}
}

func TestPeerOutlierMissing(t *testing.T) {
	got, emit := collect()
	d := build(t, `{"type":"peer.outlier","learn":"1h","missing":true}`)
	f := &fleet{d: d, emit: emit, n: 40}
	// Every node runs a health check every 10 minutes; r01n09's stops at
	// minute 200 while the node keeps logging its heartbeat.
	check := func(at time.Time, m int, node string) {
		if m%10 == 3 && (node != "r01n09" || m < 200) {
			f.line(at, node, "nhc", "nhc", "node health check passed all tests", "info")
		}
	}
	f.run(0, 200, check)
	if len(*got) != 0 {
		t.Fatalf("before: %v", summaries(*got))
	}
	f.run(200, 400, check)
	if len(*got) != 1 {
		t.Fatalf("want 1, got %v", summaries(*got))
	}
	fd := (*got)[0]
	if fd.Kind != event.Config || len(fd.Nodes) != 1 || fd.Nodes[0] != "r01n09" || !strings.Contains(fd.Summary, "r01n09 stopped logging what 39 of 40 active gpu nodes log every 1h") {
		t.Errorf("finding: %+v", fd)
	}
	// Its last check was at minute 193; two windows later is 313.
	if fd.Time.Before(t0.Add(313 * time.Minute)) {
		t.Errorf("fired at %s", fd.Time.Sub(t0))
	}
}

func TestPeerOutlierStateAndReplayEnd(t *testing.T) {
	got, emit := collect()
	d := build(t, `{"type":"peer.outlier","learn":"1h"}`)
	f := &fleet{d: d, emit: emit, n: 20}
	f.run(0, 100, nil)
	b, err := d.(module.Stateful).Save()
	if err != nil {
		t.Fatal(err)
	}
	d2 := build(t, `{"type":"peer.outlier","learn":"1h"}`)
	if err := d2.(module.Stateful).Load(b); err != nil {
		t.Fatal(err)
	}
	f.d = d2
	// The last minutes of a replay: the rare line comes, then the clock
	// jumps a day ahead. The evaluation still sees an active class.
	f.run(100, 102, func(at time.Time, m int, node string) {
		if node == "r01n02" {
			f.line(at, node, "kernel", "ecc", "EDAC MC0: corrected error on DIMM_A1", "warning")
		}
	})
	d2.(module.Ticker).Tick(t0.Add(102*time.Minute+24*time.Hour), emit)
	if len(*got) != 1 || (*got)[0].Nodes[0] != "r01n02" {
		t.Errorf("got %v", summaries(*got))
	}
}

func summaries(fs []event.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Summary)
	}
	return out
}

// 500 nodes, 300 templates each.
func BenchmarkPeerObserve(b *testing.B) {
	d, _ := module.Detectors.New([]byte(`{"type":"peer.outlier"}`), module.Env{})
	var evs []event.Event
	for n := range 500 {
		for k := range 300 {
			evs = append(evs, event.Event{Node: fmt.Sprintf("r%02dn%02d", n/32, n%32), App: "x", Template: "a b c",
				TemplateID: fmt.Sprintf("t%d", k), Labels: map[string]string{"class": "gpu"}})
		}
	}
	emit := func(event.Finding) {}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e := &evs[i%len(evs)]
		e.Received = t0.Add(time.Duration(i) * time.Millisecond)
		d.Observe(e, emit)
		if i%100000 == 0 {
			d.(module.Ticker).Tick(e.Received, emit)
		}
	}
}
