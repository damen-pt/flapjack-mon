package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/learn"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/source"
)

// bootLog writes journal-style JSON for a cluster that power-cycles: rounds
// boots of three nodes, each with services a class logs only when booting.
// extra adds messages to the last boot of n1.
func bootLog(t *testing.T, rounds int, extra ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "boots.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	at := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	enc := json.NewEncoder(f)
	line := func(node, boot, app, msg string, more map[string]string) {
		m := map[string]string{"timestamp": at.Format(time.RFC3339Nano), "host": node, "program": app, "severity": "info", "MESSAGE": msg, "_BOOT_ID": boot}
		for k, v := range more {
			m[k] = v
		}
		if err := enc.Encode(m); err != nil {
			t.Fatal(err)
		}
		at = at.Add(50 * time.Millisecond)
	}
	services := []string{"sshd", "slurmd", "munge", "chronyd", "rsyslog"}
	// The class has been up and past template.new's learning period.
	for _, n := range []string{"n0", "n1", "n2"} {
		line(n, n+"-0", "crond", "hourly job ran without output", nil)
	}
	at = at.Add(time.Hour)
	for r := 1; r <= rounds; r++ {
		for _, n := range []string{"n0", "n1", "n2"} {
			boot := fmt.Sprintf("%s-%d", n, r)
			for _, s := range services {
				line(n, boot, "systemd", "Started "+s+" service daemon.", map[string]string{"UNIT": s + ".service", "JOB_TYPE": "start", "JOB_RESULT": "done"})
				line(n, boot, s, s+" listening for work now", nil)
			}
			if n == "n1" && r == rounds {
				for _, x := range extra {
					line(n, boot, "kernel", x, nil)
				}
			}
			line(n, boot, "systemd", "Startup finished in 555ms (kernel) + 2min 8.568s (initrd) + 1min 1.736s (userspace) = 3min 10.860s.", nil)
			at = at.Add(3 * time.Minute)
			line(n, boot, "crond", "hourly job ran without output", nil)
		}
	}
	return path
}

func replayBoots(t *testing.T, disabled bool, path string) ([]event.Alert, *Pipeline) {
	t.Helper()
	cfg := testConfig(t)
	cfg.Learn.Disabled = disabled
	p, err := New(cfg, nil, Options{Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if err := p.Replay(context.Background(), []module.Source{source.NewFile(path, false)}); err != nil {
		t.Fatal(err)
	}
	as, err := p.Store().Query(context.Background(), alertstore.Query{})
	if err != nil {
		t.Fatal(err)
	}
	return as, p
}

// TestRebootingCluster: a cluster that reboots raises an alert per message
// without learning, and with it one for the boot that differs.
func TestRebootingCluster(t *testing.T) {
	path := bootLog(t, 3, "Out of memory: Killed process 77 (init-script) total-vm:1kB", "firmware bug spotted by nobody before")
	off, _ := replayBoots(t, true, path)
	if len(off) < 8 {
		t.Fatalf("expected a storm without learning, got %d alerts", len(off))
	}
	on, p := replayBoots(t, false, path)
	var rules, boots int
	for _, a := range on {
		switch {
		case a.Detector == "rule:kernel.oom":
			rules++
		case a.Detector == learn.Detector:
			boots++
			if len(a.Nodes) != 1 || a.Nodes[0] != "n1" || !strings.Contains(a.Summary, "firmware bug") {
				t.Errorf("boot report: %v %s", a.Nodes, a.Summary)
			}
		default:
			t.Errorf("unexpected alert %s: %s", a.Detector, a.Summary)
		}
	}
	if rules != 1 || boots != 1 {
		t.Errorf("%d OOM alerts and %d boot reports, want one of each", rules, boots)
	}
	if s := p.Stats().Learn; s == nil || s.Boots != 9 || s.Reported != 1 || s.Held == 0 {
		t.Errorf("stats: %+v", s)
	}
}
