package activity

import (
	"slices"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

var t0 = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

type feed struct {
	t      *Tracker
	sealed []Summary
}

func (f *feed) line(sec int, node, app, msg string, fields map[string]any) *event.Event {
	at := t0.Add(time.Duration(sec) * time.Second)
	e := &event.Event{Time: at, Received: at, Node: node, App: app, Message: msg, Fields: fields, TemplateID: app + msg[:min(8, len(msg))]}
	f.t.Apply(e)
	return e
}

func (f *feed) tick(sec int) {
	f.t.Tick(t0.Add(time.Duration(sec)*time.Second), func(s Summary) { f.sealed = append(f.sealed, s) })
}

func TestSessionLifecycle(t *testing.T) {
	f := &feed{t: New(Config{})}
	sess := map[string]any{"_AUDIT_SESSION": "7", "_AUDIT_LOGINUID": "1001"}
	f.line(0, "login01", "sshd-session", "Accepted publickey for alice from 10.0.2.2 port 52814 ssh2: ED25519 SHA256:x", sess)
	f.line(0, "login01", "sshd", "pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)", sess)
	f.line(1, "login01", "systemd-logind", "New session 7 of user alice.", nil)
	e := f.line(30, "login01", "sudo", "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart chronyd", sess)
	if e.Get(FieldActor) != "alice" || e.Get(FieldSession) != "login01:7" {
		t.Errorf("sudo line tags: actor %q session %q", e.Get(FieldActor), e.Get(FieldSession))
	}
	// A root process in alice's session is still alice's.
	e = f.line(31, "login01", "systemd", "Reloading.", map[string]any{"_AUDIT_SESSION": "7", "_AUDIT_LOGINUID": "1001"})
	if e.Get(FieldActor) != "alice" {
		t.Errorf("login uid not resolved: %q", e.Get(FieldActor))
	}
	if len(f.t.Hot()) != 1 {
		t.Fatalf("hot: %+v", f.t.Hot())
	}
	f.line(90, "login01", "systemd-logind", "Removed session 7.", nil)
	f.tick(100)
	if len(f.sealed) != 0 {
		t.Fatalf("sealed during the grace period")
	}
	f.tick(121)
	if len(f.sealed) != 1 {
		t.Fatalf("sealed %d", len(f.sealed))
	}
	s := f.sealed[0]
	if s.Kind != "session" || s.Key != "login01:7" || s.Actor != "alice" || s.UID != "1001" || s.State != "closed" ||
		s.From != "10.0.2.2" || s.Privilege != 1 || s.Events != 6 || s.Seconds != 90 ||
		!slices.Equal(s.Commands, []string{"/usr/bin/systemctl restart chronyd"}) {
		t.Errorf("summary: %+v", s)
	}
	if len(f.t.Hot()) != 0 {
		t.Errorf("still hot after close")
	}
}

func TestJobLifecycle(t *testing.T) {
	f := &feed{t: New(Config{})}
	// Bob logged in on the login node earlier: his uid is known cluster-wide.
	f.line(-60, "login01", "sshd-session", "pam_unix(sshd:session): session opened for user bob(uid=1003) by bob(uid=0)", nil)
	f.line(0, "head", "slurmctld", "_slurm_rpc_submit_batch_job: JobId=42 InitPrio=4294901759 usec=530", nil)
	f.line(0, "head", "slurmctld", "sched: Allocate JobId=42 NodeList=r1n[01-02] #CPUs=2 Partition=compute", nil)
	f.line(1, "r1n01", "slurmd", "Launching batch job 42 for UID 1003", nil)
	f.line(1, "r1n01", "slurmstepd", "[42.batch] task/cgroup: _memcg_initialize: job: alloc=0MB mem.limit=1024MB", nil)
	e := f.line(2, "r1n02", "kernel", "oom-kill:constraint=CONSTRAINT_MEMCG", map[string]any{"_SYSTEMD_CGROUP": "/system.slice/slurmstepd.scope/job_42/step_0/user/task_0"})
	if e.Get(FieldJob) != "42" {
		t.Errorf("cgroup job tag: %q", e.Get(FieldJob))
	}
	f.line(3, "head", "slurmctld", "_job_complete: JobId=42 WEXITSTATUS 1", nil)
	f.line(3, "head", "slurmctld", "_job_complete: JobId=42 done", nil)
	// A line from another node, on another partition, after the end: still
	// counted, because the job seals only after the grace period.
	f.line(4, "r1n02", "slurmstepd", "slurmstepd: [42.batch] done with job", nil)
	f.tick(40)
	if len(f.sealed) != 1 {
		t.Fatalf("sealed %d: %+v", len(f.sealed), f.sealed)
	}
	s := f.sealed[0]
	if s.Kind != "job" || s.Key != "42" || s.ExitCode != "1" || s.UID != "1003" || s.Actor != "bob" || s.State != "closed" ||
		!slices.Equal(s.Nodes, []string{"head", "r1n01", "r1n02"}) || s.Events != 8 {
		t.Errorf("summary: %+v", s)
	}
	// Later still: tagged, counted as late, doesn't reopen the job.
	e = f.line(50, "r1n01", "slurmd", "Launching batch job 42 for UID 1003", nil)
	if e.Get(FieldJob) != "42" || len(f.t.Hot()) != 0 || f.t.Stats().Late != 1 {
		t.Errorf("late line: tag %q hot %+v stats %+v", e.Get(FieldJob), f.t.Hot(), f.t.Stats())
	}
}

func TestJobEndsWithoutCompletion(t *testing.T) {
	f := &feed{t: New(Config{})}
	f.line(0, "head", "slurmctld", "slurmctld: sched: Allocate JobId=5 NodeList=r1n01 #CPUs=1 Partition=compute", nil)
	f.line(1, "r1n01", "slurmd", "slurmd: Launching batch job 5 for UID 2004", nil)
	f.line(5, "head", "slurmctld", "slurmctld: _slurm_rpc_kill_job: REQUEST_KILL_JOB JobId=5 uid 2004", nil)
	f.line(6, "head", "slurmctld", "slurmctld: _build_node_list: No nodes satisfy JobId=6 requirements in partition compute", nil)
	// Job 7 started and then nothing: Slurm logs no time limit at info.
	f.line(7, "r1n01", "slurmd", "slurmd: Launching batch job 7 for UID 2004", nil)
	f.tick(60)
	states := map[string]string{}
	for _, s := range f.sealed {
		states[s.Key] = s.State
	}
	if states["5"] != "cancelled" || states["6"] != "rejected" || states["7"] != "" {
		t.Errorf("states after a minute: %v", states)
	}
	f.tick(7 + 2*3600 + 1)
	for _, s := range f.sealed {
		states[s.Key] = s.State
	}
	if states["7"] != "idle" {
		t.Errorf("job 7 after job_idle: %v", states)
	}
}

func TestSessionIDReusedAfterReboot(t *testing.T) {
	f := &feed{t: New(Config{})}
	f.line(0, "r1n01", "systemd-logind", "New session 1 of user alice.", nil)
	f.line(10, "r1n01", "systemd-logind", "Removed session 1.", nil)
	f.tick(41)
	f.line(300, "r1n01", "systemd-logind", "New session 1 of user bob.", nil) // the node rebooted
	f.line(310, "r1n01", "systemd-logind", "Removed session 1.", nil)
	f.tick(341)
	if len(f.sealed) != 2 || f.sealed[1].Actor != "bob" || f.t.Stats().Late != 0 {
		t.Errorf("sealed %+v late %d", f.sealed, f.t.Stats().Late)
	}
}

func TestIdleSealAndRestart(t *testing.T) {
	f := &feed{t: New(Config{})}
	f.line(0, "r2n01", "sshd", "Accepted publickey for bob from 10.100.0.1 port 4000 ssh2", map[string]any{"_AUDIT_SESSION": "3"})
	f.line(5, "r2n01", "bash", "something bob ran", map[string]any{"_AUDIT_SESSION": "3"})
	b, err := f.t.Save()
	if err != nil {
		t.Fatal(err)
	}
	t2 := New(Config{})
	if err := t2.Load(b); err != nil {
		t.Fatal(err)
	}
	var sealed []Summary
	t2.Tick(t0.Add(10*time.Minute), func(s Summary) { sealed = append(sealed, s) })
	if len(sealed) != 0 {
		t.Fatalf("sealed before idle")
	}
	t2.Tick(t0.Add(31*time.Minute), func(s Summary) { sealed = append(sealed, s) })
	if len(sealed) != 1 || sealed[0].State != "idle" || sealed[0].Actor != "bob" || sealed[0].Templates != 2 || sealed[0].Events != 2 {
		t.Errorf("idle seal: %+v", sealed)
	}
}

// systemd's user manager runs in its own session; its first line is the
// PAM line naming the user.
func TestUserManagerSessionNamed(t *testing.T) {
	f := &feed{t: New(Config{})}
	m := map[string]any{"_AUDIT_SESSION": "18", "_AUDIT_LOGINUID": "2002"}
	e := f.line(0, "login01", "systemd", "pam_unix(systemd-user:session): session opened for user bob(uid=2002) by bob(uid=0)", m)
	f.line(1, "login01", "systemd", "Queued start job for default target Main User Target.", m)
	if e.Get(FieldActor) != "bob" || f.t.Hot()[0].Actor != "bob" {
		t.Errorf("actor %q, hot %+v", e.Get(FieldActor), f.t.Hot())
	}
}

func TestExpandNodes(t *testing.T) {
	for in, want := range map[string][]string{
		"r1n[01-03]":          {"r1n01", "r1n02", "r1n03"},
		"r1n[01,03],r2n01":    {"r1n01", "r1n03", "r2n01"},
		"login01":             {"login01"},
		"gpu[8-10]":           {"gpu8", "gpu9", "gpu10"},
		"a[1-2],b[007-008],c": {"a1", "a2", "b007", "b008", "c"},
	} {
		if got := expandNodes(in); !slices.Equal(got, want) {
			t.Errorf("%s: %v", in, got)
		}
	}
}

// sshd logs the login's source before the session exists; the address is
// carried to the session by the sshd process's pid.
func TestLoginSourceCarriedOver(t *testing.T) {
	tr := New(Config{})
	apply := func(sec int, pid int, msg string, fields map[string]any) {
		at := t0.Add(time.Duration(sec) * time.Second)
		tr.Apply(&event.Event{Time: at, Received: at, Node: "login01", App: "sshd-session", PID: pid, Message: msg, Fields: fields, TemplateID: msg[:5]})
	}
	apply(0, 900, "Accepted publickey for dave from 10.0.2.2 port 51000 ssh2", nil)
	apply(0, 901, "Accepted publickey for erin from 10.9.9.9 port 51001 ssh2", nil) // another login, another process
	apply(1, 900, "pam_unix(sshd:session): session opened for user dave(uid=2004) by dave(uid=0)",
		map[string]any{"_AUDIT_SESSION": "121", "_AUDIT_LOGINUID": "2004"})
	h := tr.Hot()
	if len(h) != 1 || h[0].Key != "login01:121" || h[0].From != "10.0.2.2" || h[0].Actor != "dave" {
		t.Errorf("hot: %+v", h)
	}
}
