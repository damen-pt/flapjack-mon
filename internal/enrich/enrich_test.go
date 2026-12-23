package enrich

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/damen-pt/flapmon/internal/event"
)

func TestApply(t *testing.T) {
	f := filepath.Join(t.TempDir(), "labels.json")
	os.WriteFile(f, []byte(`{"patterns":[{"match":"r0*","labels":{"class":"compute"}}],"nodes":{"r02n02":{"class":"gpu"}}}`), 0o644)
	en, err := New(Config{LabelsFile: f, NodePattern: `^(?P<rack>r\d+)n\d+$`})
	if err != nil {
		t.Fatal(err)
	}
	for node, want := range map[string]map[string]string{
		"R01N05.cluster.local": {"rack": "r01", "class": "compute"},
		"r02n02":               {"rack": "r02", "class": "gpu"},
		"login1":               {"class": "default"},
		"10.99.1.2":            {"class": "default"},
	} {
		e := event.Event{Node: node}
		en.Apply(&e)
		if len(e.Labels) != len(want) {
			t.Errorf("%s: labels %v, want %v", node, e.Labels, want)
		}
		for k, v := range want {
			if e.Labels[k] != v {
				t.Errorf("%s: %s=%q, want %q", node, k, e.Labels[k], v)
			}
		}
	}
	e := event.Event{Node: "r01n01.x"}
	en.Apply(&e)
	if e.Node != "r01n01" {
		t.Errorf("node %q", e.Node)
	}
	// An IP stays whole; labels already on the event win.
	e = event.Event{Node: "10.99.1.2", Labels: map[string]string{"class": "bmc"}}
	en.Apply(&e)
	if e.Node != "10.99.1.2" || e.Labels["class"] != "bmc" {
		t.Errorf("got %+v", e)
	}
}
