package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

func ev(node, app, msg string, at time.Time) *event.Event {
	return &event.Event{Node: node, App: app, Message: msg, Time: at, Received: at}
}

func TestHostlist(t *testing.T) {
	got := ExpandHostlist("n[001-003,007],gpu1,r[1-2]n[01-02]")
	want := []string{"n001", "n002", "n003", "n007", "gpu1", "r1n[01-02]", "r2n[01-02]"}
	// Nested ranges are expanded one level only.
	if !slices.Equal(got[:5], want[:5]) {
		t.Errorf("got %v", got)
	}
}

func TestSlurmAnnotate(t *testing.T) {
	d := build(t, `{"type":"slurm"}`).(*slurmJobs)
	emit := func(event.Finding) {}
	d.Observe(ev("head", "slurmctld", "sched: Allocate JobId=4711 NodeList=n[01-02] #CPUs=64 Partition=gpu", t0), emit)
	d.Observe(ev("head", "slurmctld", "_slurm_rpc_submit_batch_job: JobId=4711 InitPrio=1 UserId=alice(1001)", t0), emit)
	d.Observe(ev("n03", "slurmd", "Launching batch job 4712 for UID 1002", t0), emit)
	f := event.Finding{Nodes: []string{"n02"}, Labels: map[string]string{"rack": "r1"}}
	d.Annotate(&f)
	if f.Labels["job"] != "4711" || f.Labels["user"] != "alice" || f.Labels["uid"] != "1001" || f.Labels["rack"] != "r1" {
		t.Errorf("labels %v", f.Labels)
	}
	both := event.Finding{Nodes: []string{"n01", "n03"}}
	d.Annotate(&both)
	if both.Labels["jobs"] != "4711,4712" {
		t.Errorf("two jobs: %v", both.Labels)
	}
	d.Observe(ev("head", "slurmctld", "_job_complete: JobId=4711 WEXITSTATUS 0", t0), emit)
	after := event.Finding{Nodes: []string{"n02"}}
	d.Annotate(&after)
	if after.Labels != nil {
		t.Errorf("after completion: %v", after.Labels)
	}
}

func TestTrendRising(t *testing.T) {
	d := build(t, `{"type":"trend","bucket":"1m"}`)
	got, emit := collect()
	tick := d.(interface {
		Tick(time.Time, func(event.Finding))
	})
	// 1, 2, 4, 6 corrected errors per minute.
	at := t0
	for _, n := range []int{1, 2, 4, 6} {
		for i := range n {
			d.Observe(ev("n07", "kernel", "EDAC MC0: 1 CE memory read error on CPU_SrcID#0_Ha#0_Chan#1_DIMM#0", at.Add(time.Duration(i)*time.Second)), emit)
		}
		at = at.Add(time.Minute)
	}
	tick.Tick(at, emit)
	if len(*got) == 0 || (*got)[0].Detector != "trend:memory.ce_rising" || !strings.Contains((*got)[0].Summary, "1, 2, 4") || !strings.Contains((*got)[len(*got)-1].Summary, "2, 4, 6") {
		t.Fatalf("findings %+v", *got)
	}
	// Flat counts don't fire.
	flat := build(t, `{"type":"trend","bucket":"1m"}`)
	none, emit2 := collect()
	for m := range 5 {
		for i := range 3 {
			flat.Observe(ev("n08", "kernel", "EDAC MC0: 1 CE error", t0.Add(time.Duration(m)*time.Minute+time.Duration(i)*time.Second)), emit2)
		}
	}
	if len(*none) != 0 {
		t.Errorf("flat fired: %+v", *none)
	}
}

func TestSequenceGuessThenLogin(t *testing.T) {
	d := build(t, `{"type":"sequence"}`)
	got, emit := collect()
	for i := range 6 {
		d.Observe(ev("n01", "sshd", fmt.Sprintf("Failed password for root from 203.0.113.9 port %d ssh2", 4000+i), t0.Add(time.Duration(i)*time.Second)), emit)
	}
	// A different address logging in doesn't complete it.
	d.Observe(ev("n01", "sshd", "Accepted password for bob from 10.0.0.5 port 1 ssh2", t0.Add(10*time.Second)), emit)
	if len(*got) != 0 {
		t.Fatal("fired on another address")
	}
	d.Observe(ev("n02", "sshd", "Accepted password for alice from 203.0.113.9 port 2 ssh2", t0.Add(20*time.Second)), emit)
	if len(*got) != 1 || (*got)[0].Severity != event.Critical || (*got)[0].Summary != "203.0.113.9 logged in as alice after repeated failed attempts" ||
		!slices.Equal((*got)[0].Nodes, []string{"n01", "n02"}) {
		t.Fatalf("findings %+v", *got)
	}
}

func TestSequencePersistence(t *testing.T) {
	d := build(t, `{"type":"sequence"}`)
	got, emit := collect()
	d.Observe(ev("n01", "sshd", "Accepted publickey for mallory from 198.51.100.7 port 22 ssh2", t0), emit)
	d.Observe(ev("n01", "sudo", "mallory : TTY=pts/0 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/bash", t0.Add(time.Minute)), emit)
	d.Observe(ev("n01", "sudo", "mallory : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/tee -a /root/.ssh/authorized_keys", t0.Add(2*time.Minute)), emit)
	if len(*got) != 1 || !strings.Contains((*got)[0].Summary, "mallory logged in from 198.51.100.7") {
		t.Fatalf("findings %+v", *got)
	}
	// Too late: outside the hour.
	d.Observe(ev("n01", "sshd", "Accepted publickey for eve from 198.51.100.8 port 22 ssh2", t0), emit)
	d.Observe(ev("n01", "sudo", "eve : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash", t0.Add(time.Minute)), emit)
	d.Observe(ev("n01", "crontab", "(eve) REPLACE (eve)", t0.Add(2*time.Hour)), emit)
	if len(*got) != 1 {
		t.Errorf("fired outside the window: %+v", (*got)[1:])
	}
}

func TestLoginsBaseline(t *testing.T) {
	d := build(t, `{"type":"logins","learn":"24h","min_logins":5,"timezone":"UTC"}`)
	got, emit := collect()
	for day := range 6 {
		at := t0.Add(time.Duration(day) * 24 * time.Hour) // 08:00 UTC
		d.Observe(ev("login1", "sshd", "Accepted publickey for alice from 10.1.2.3 port 1 ssh2", at), emit)
	}
	if len(*got) != 0 {
		t.Fatalf("fired while learning: %+v", *got)
	}
	d.Observe(ev("login1", "sshd", "Accepted publickey for alice from 10.1.2.77 port 1 ssh2", t0.Add(7*24*time.Hour)), emit)
	if len(*got) != 0 {
		t.Fatalf("same /24 fired: %+v", *got)
	}
	d.Observe(ev("login1", "sshd", "Accepted publickey for alice from 203.0.113.50 port 1 ssh2", t0.Add(7*24*time.Hour+15*time.Hour)), emit)
	var dets []string
	for _, f := range *got {
		dets = append(dets, f.Detector)
	}
	if !slices.Equal(dets, []string{"logins.new_network", "logins.unusual_hour"}) {
		t.Errorf("findings %v", dets)
	}
}
