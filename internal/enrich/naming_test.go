package enrich

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAddressNames(t *testing.T) {
	labels := write(t, "labels.json", `{"addresses":{"10.1.12.7":"r12n07","fd00::7":"r12n07"},
	  "patterns":[{"match":"r12n*","labels":{"class":"gpu"}}]}`)
	hosts := write(t, "hosts", "# comment\n10.1.12.7  ignored-labels-file-wins\n10.2.0.1 leaf01.mgmt leaf01  # switch\nbad line\n")
	en, err := New(Config{LabelsFile: labels, HostsFiles: []string{hosts}, NodePattern: `^(?P<rack>r\d+)n\d+$`})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{"10.1.12.7": "r12n07", "::ffff:10.1.12.7": "r12n07", "FD00::7": "r12n07", "10.2.0.1": "leaf01", "10.9.9.9": "10.9.9.9"} {
		e := event.Event{Node: addr}
		en.Apply(&e)
		if e.Node != want {
			t.Errorf("%s: node %q, want %q", addr, e.Node, want)
		}
		if want == "r12n07" && (e.Labels["class"] != "gpu" || e.Labels["rack"] != "r12" || e.Get("node_ip") == "") {
			t.Errorf("%s: labels %v fields %v", addr, e.Labels, e.Fields)
		}
	}
	if _, err := New(Config{LabelsFile: write(t, "bad.json", `{"addresses":{"not-an-ip":"x"}}`)}); err == nil {
		t.Error("bad address accepted")
	}
}

func TestReverseDNS(t *testing.T) {
	en, err := New(Config{ReverseDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	calls := make(chan string, 10)
	en.rdns.lookupFn = func(_ context.Context, addr string) ([]string, error) {
		calls <- addr
		if addr == "10.0.0.5" {
			return []string{"r03n05.cluster.local."}, nil
		}
		return nil, errors.New("no such host")
	}
	apply := func(addr string) string {
		e := event.Event{Node: addr}
		en.Apply(&e)
		return e.Node
	}
	// The first event keeps the address while the lookup runs.
	if got := apply("10.0.0.5"); got != "10.0.0.5" {
		t.Errorf("first: %q", got)
	}
	<-calls
	deadline := time.Now().Add(2 * time.Second)
	for apply("10.0.0.5") != "r03n05" {
		if time.Now().After(deadline) {
			t.Fatal("name never arrived")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Failures are cached too: no second lookup.
	apply("10.0.0.6")
	<-calls
	time.Sleep(20 * time.Millisecond)
	apply("10.0.0.6")
	select {
	case a := <-calls:
		t.Errorf("looked up %s again", a)
	case <-time.After(50 * time.Millisecond):
	}
}

const ibSample = `#
# Topology file: generated on Wed Dec 16 18:00:00 2026
#
vendid=0x2c9
devid=0xd2f0
sysimgguid=0xb83fd20300a1b2c0
switchguid=0xb83fd20300a1b2c0(b83fd20300a1b2c0)
Switch	41 "S-b83fd20300a1b2c0"		# "MF0;leaf01:MQM8790/U1" enhanced port 0 lid 3 lmc 0
[1]	"H-0c42a10300f1e2d0"[1](c42a10300f1e2d0) 		# "r12n07 mlx5_0" lid 12 4xHDR
[2]	"H-0c42a10300f1e2e0"[1](c42a10300f1e2e0) 		# "r12n08 HCA-1" lid 13 4xHDR
[40]	"S-b83fd20300a1c000"[1]		# "MF0;spine01:MQM8790/U1" lid 2 4xHDR

vendid=0x2c9
devid=0xd2f0
switchguid=0xb83fd20300a1b3c0(b83fd20300a1b3c0)
Switch	41 "S-b83fd20300a1b3c0"		# "MF0;leaf02:MQM8790/U1" enhanced port 0 lid 4 lmc 0
[1]	"H-0c42a10300f1e2d8"[1](c42a10300f1e2d8) 		# "r12n07 mlx5_1" lid 14 4xHDR

Switch	41 "S-b83fd20300a1c000"		# "MF0;spine01:MQM8790/U1" enhanced port 0 lid 2 lmc 0
[1]	"S-b83fd20300a1b2c0"[40]		# "MF0;leaf01:MQM8790/U1" lid 3 4xHDR

Switch	41 "S-00000000000000a1"		# "Mellanox Technologies Aggregation Node" enhanced port 0 lid 7 lmc 0
[3]	"H-0c42a10300f1e3f0"[1](c42a10300f1e3f0) 		# "gpu01 mlx5_0" lid 21 4xHDR
Switch	41 "S-00000000000000a2"		# "Mellanox Technologies Aggregation Node" enhanced port 0 lid 8 lmc 0
[3]	"H-0c42a10300f1e400"[1](c42a10300f1e400) 		# "gpu02 mlx5_0" lid 22 4xHDR

vendid=0x2c9
Ca	1 "H-0c42a10300f1e2d0"		# "r12n07 mlx5_0"
[1](c42a10300f1e2d0) 	"S-b83fd20300a1b2c0"[1]		# lid 12 lmc 0 "MF0;leaf01:MQM8790/U1" lid 3 4xHDR
`

func TestIBNetDiscover(t *testing.T) {
	got, err := ParseIBNetDiscover(strings.NewReader(ibSample))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"r12n07": {"leaf01", "leaf02"},
		"r12n08": {"leaf01"},
		"gpu01":  {"S-00000000000000a1"}, // unnamed switches share a description
		"gpu02":  {"S-00000000000000a2"},
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Errorf("%s: %v, want %v", k, got[k], v)
		}
	}
}

func TestTopologyLabelsAndReload(t *testing.T) {
	f := write(t, "ib.txt", ibSample)
	labels := write(t, "labels.json", `{"nodes":{"r12n08":{"switch":"override"}}}`)
	en, err := New(Config{IBTopology: f, LabelsFile: labels})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	en.now = func() time.Time { return now }
	labelsOf := func(node string) map[string]string {
		e := event.Event{Node: node}
		en.Apply(&e)
		return e.Labels
	}
	if l := labelsOf("r12n07.cluster"); l["switch"] != "leaf01" || l["switches"] != "leaf01,leaf02" {
		t.Errorf("r12n07: %v", l)
	}
	if l := labelsOf("r12n08"); l["switch"] != "override" {
		t.Errorf("labels file should win: %v", l)
	}
	// Recabled: the file changes and is picked up after the check interval.
	os.WriteFile(f, []byte(strings.Replace(ibSample, `"r12n07 mlx5_0"`, `"r12n09 mlx5_0"`, 1)+"\n"), 0o644)
	if l := labelsOf("r12n09"); l["switch"] != "" {
		t.Errorf("reloaded too early: %v", l)
	}
	now = now.Add(time.Minute)
	if l := labelsOf("r12n09"); l["switch"] != "leaf01" {
		t.Errorf("not reloaded: %v", l)
	}
	if l := labelsOf("r12n07"); l["switch"] != "leaf02" {
		t.Errorf("r12n07 after reload: %v", l)
	}
	if _, err := New(Config{IBTopology: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Error("missing topology accepted")
	}
}
