package audit

import (
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/parse"
)

var t0 = time.Date(2026, 12, 16, 18, 0, 0, 0, time.UTC)

// line makes an event the way the file source does from an audit.log line.
func line(s string, at time.Time) event.Event {
	e := parse.Line(s, "file", at)
	e.Node = "r12n07"
	e.Received = at
	return e
}

func run(a *Assembler, events ...event.Event) []event.Event {
	var out []event.Event
	emit := func(e event.Event) { out = append(out, e) }
	for _, e := range events {
		if !a.Add(e, emit) {
			out = append(out, e)
		}
	}
	return out
}

func TestParseRecordShapes(t *testing.T) {
	tests := []struct {
		name string
		e    event.Event
		want Record
	}{
		{"audit.log", line(`type=SYSCALL msg=audit(1797464404.553:20456): arch=c000003e syscall=59 success=yes`, t0),
			Record{Type: "SYSCALL", Serial: 20456, Time: time.Unix(1797464404, 553e6).UTC(), Body: "arch=c000003e syscall=59 success=yes"}},
		{"node prefix", line(`node=r12n08 type=USER_LOGIN msg=audit(1797464404.5:7): pid=1 res=success`, t0),
			Record{Node: "r12n08", Type: "USER_LOGIN", Serial: 7, Time: time.Unix(1797464404, 500e6).UTC(), Body: "pid=1 res=success"}},
		{"kernel log", event.Event{App: "audit", Message: `type=1400 audit(1797464268.283:20370): avc:  denied  { search } for  pid=1`},
			Record{Type: "AVC", Serial: 20370, Time: time.Unix(1797464268, 283e6).UTC(), Body: "avc:  denied  { search } for  pid=1"}},
		{"journald", event.Event{Time: t0, Message: "USER_LOGIN pid=1 res=success",
			Fields: map[string]any{"_AUDIT_ID": "99", "_AUDIT_TYPE_NAME": "USER_LOGIN"}},
			Record{Type: "USER_LOGIN", Serial: 99, Time: t0, Body: "pid=1 res=success"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseRecord(&tc.e)
			if !ok {
				t.Fatal("not recognised")
			}
			if got != tc.want {
				t.Errorf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
	for _, m := range []string{"Accepted publickey for alice", "type=foo bar", "type=X msg=audit(abc:1): x"} {
		e := event.Event{Message: m}
		if _, ok := ParseRecord(&e); ok {
			t.Errorf("%q recognised as audit", m)
		}
	}
}

// A command run by a logged-in user: SYSCALL, EXECVE (one argument
// hex-encoded because it has a space), CWD, PATH, PROCTITLE, EOE.
func TestExecveEvent(t *testing.T) {
	a := New(Config{})
	lines := []string{
		`type=SYSCALL msg=audit(1797464500.100:500): arch=c000003e syscall=59 success=yes exit=0 a0=55 a1=56 a2=57 a3=0 items=2 ppid=100 pid=4242 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm="curl" exe="/usr/bin/curl" subj=unconfined key="exec"`,
		`type=EXECVE msg=audit(1797464500.100:500): argc=3 a0="curl" a1="-s" a2=687474703A2F2F782F612062`,
		`type=CWD msg=audit(1797464500.100:500): cwd="/tmp"`,
		`type=PATH msg=audit(1797464500.100:500): item=0 name="/usr/bin/curl" inode=1 dev=fd:00 mode=0100755 nametype=NORMAL`,
		`type=PATH msg=audit(1797464500.100:500): item=1 name="/lib64/ld-linux-x86-64.so.2" inode=2 nametype=NORMAL`,
		`type=PROCTITLE msg=audit(1797464500.100:500): proctitle=6375726C002D73`,
		`type=EOE msg=audit(1797464500.100:500): `,
	}
	var events []event.Event
	for _, l := range lines {
		events = append(events, line(l, t0))
	}
	out := run(a, events...)
	if len(out) != 1 {
		t.Fatalf("events %d, want 1: %+v", len(out), out)
	}
	e := out[0]
	want := `EXECVE syscall=execve key="exec" success=yes auid=1000 uid=0 exe="/usr/bin/curl" cmd="curl -s http://x/a b" name="/usr/bin/curl" name="/lib64/ld-linux-x86-64.so.2"`
	if e.Message != want {
		t.Errorf("message\n got %s\nwant %s", e.Message, want)
	}
	if e.App != "audit" || e.Node != "r12n07" || e.PID != 4242 || e.Severity != "info" {
		t.Errorf("app=%q node=%q pid=%d sev=%q", e.App, e.Node, e.PID, e.Severity)
	}
	if !e.Time.Equal(time.Unix(1797464500, 100e6)) {
		t.Errorf("time %v", e.Time)
	}
	for k, v := range map[string]string{"audit.type": "EXECVE", "audit.key": "exec", "audit.cwd": "/tmp", "audit.serial": "500",
		"audit.exe": "/usr/bin/curl", "audit.types": "SYSCALL,EXECVE,CWD,PATH,PROCTITLE", "audit.tty": "pts0"} {
		if got := e.Get(k); got != v {
			t.Errorf("%s=%q, want %q", k, got, v)
		}
	}
	if strings.Count(e.Raw, "\n") != len(lines)-2 { // EOE isn't kept
		t.Errorf("raw has %d lines", strings.Count(e.Raw, "\n")+1)
	}
	if s := a.Stats(); s.Records != 7 || s.Events != 1 || s.Pending != 0 {
		t.Errorf("stats %+v", s)
	}
}

// Writing ~/.ssh/authorized_keys from a relative path, with ENRICHED
// format names, and a failed open of /etc/shadow.
func TestPathsAndEnriched(t *testing.T) {
	a := New(Config{})
	gs := "\x1d"
	out := run(a,
		line(`type=SYSCALL msg=audit(1797464600.000:600): arch=c000003e syscall=257 success=yes exit=3 pid=9 auid=1000 uid=1000 comm="vim" exe="/usr/bin/vim" key="ssh"`+gs+`ARCH=x86_64 SYSCALL=openat AUID="alice" UID="alice"`, t0),
		line(`type=CWD msg=audit(1797464600.000:600): cwd="/home/alice/.ssh"`, t0),
		line(`type=PATH msg=audit(1797464600.000:600): item=0 name="/home/alice/.ssh/" nametype=PARENT`, t0),
		line(`type=PATH msg=audit(1797464600.000:600): item=1 name="authorized_keys" nametype=CREATE`, t0),
		line(`type=EOE msg=audit(1797464600.000:600): `, t0),
		line(`type=SYSCALL msg=audit(1797464601.000:601): arch=c000003e syscall=257 success=no exit=-13 pid=10 auid=1000 uid=1000 comm="cat" exe="/usr/bin/cat" key=(null)`, t0),
		line(`type=PATH msg=audit(1797464601.000:601): item=0 name="/etc/shadow" nametype=NORMAL`, t0),
		line(`type=EOE msg=audit(1797464601.000:601): `, t0),
	)
	if len(out) != 2 {
		t.Fatalf("events %d", len(out))
	}
	if want := `SYSCALL syscall=openat key="ssh" success=yes auid=alice uid=alice exe="/usr/bin/vim" name="/home/alice/.ssh/authorized_keys" name="/home/alice/.ssh/"`; out[0].Message != want {
		t.Errorf("message\n got %s\nwant %s", out[0].Message, want)
	}
	if want := `SYSCALL syscall=openat success=no auid=1000 uid=1000 exe="/usr/bin/cat" name="/etc/shadow"`; out[1].Message != want {
		t.Errorf("message\n got %s\nwant %s", out[1].Message, want)
	}
	if out[1].Severity != "warning" {
		t.Errorf("failed syscall severity %q", out[1].Severity)
	}
}

// User-space records are whole events: no waiting.
func TestUserRecordsAtOnce(t *testing.T) {
	a := New(Config{})
	out := run(a,
		line(`type=USER_AUTH msg=audit(1797201483.479:10345): pid=601591 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:sshd_session_t:s0-s0:c0.c1023 msg='op=PAM:authentication grantors=? acct="alice" exe="/usr/bin/su" hostname=? addr=? terminal=pts/0 res=failed'`, t0),
		line(`type=SERVICE_START msg=audit(1797202807.171:10832): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='unit=snapper-timeline comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=success'`, t0),
	)
	if len(out) != 2 {
		t.Fatalf("events %d", len(out))
	}
	if want := `USER_AUTH op=PAM:authentication acct="alice" exe="/usr/bin/su" terminal=pts/0 res=failed uid=0 auid=unset`; out[0].Message != want {
		t.Errorf("message\n got %s\nwant %s", out[0].Message, want)
	}
	if out[0].Severity != "warning" || out[0].Get("audit.res") != "failed" || out[0].Get("audit.acct") != "alice" || out[0].PID != 601591 {
		t.Errorf("%+v", out[0])
	}
	if want := `SERVICE_START unit=snapper-timeline comm="systemd" exe="/usr/lib/systemd/systemd" res=success uid=0 auid=unset`; out[1].Message != want {
		t.Errorf("message\n got %s\nwant %s", out[1].Message, want)
	}
}

// Kernel records without syscall auditing have no EOE: they wait, then go.
// Records of two events interleave.
func TestWaitAndInterleave(t *testing.T) {
	a := New(Config{})
	var out []event.Event
	emit := func(e event.Event) { out = append(out, e) }
	a.Add(line(`type=AVC msg=audit(1797464268.283:20370): avc:  denied  { search } for  pid=726549 comm="amdgpu_top" name="accel" dev="devtmpfs" ino=516 scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023 tcontext=system_u:object_r:accelerator_device_t:s0 tclass=dir permissive=0`, t0), emit)
	a.Add(line(`type=ANOM_PROMISCUOUS msg=audit(1797464268.290:20371): dev=eth0 prom=256 old_prom=0 auid=0 uid=0 gid=0 ses=584`, t0), emit)
	a.Add(line(`type=SYSCALL msg=audit(1797464268.283:20370): arch=c000003e syscall=257 success=no exit=-13 pid=726549 auid=1000 uid=1000 comm="amdgpu_top" exe="/usr/bin/amdgpu_top"`, t0.Add(10*time.Millisecond)), emit)
	if len(out) != 0 {
		t.Fatalf("emitted before the wait: %+v", out)
	}
	a.Flush(t0.Add(time.Second), emit)
	if len(out) != 0 {
		t.Fatal("emitted before the wait")
	}
	a.Flush(t0.Add(3*time.Second), emit)
	if len(out) != 2 {
		t.Fatalf("events %d, want 2", len(out))
	}
	avc := out[0]
	if !strings.HasPrefix(avc.Message, `AVC avc:  denied  { search } for  pid=726549 comm="amdgpu_top"`) ||
		!strings.HasSuffix(avc.Message, `syscall=openat success=no auid=1000 uid=1000 exe="/usr/bin/amdgpu_top"`) {
		t.Errorf("AVC message %s", avc.Message)
	}
	if avc.Severity != "warning" || avc.Get("audit.tclass") != "dir" || avc.Get("audit.types") != "AVC,SYSCALL" {
		t.Errorf("AVC %+v", avc)
	}
	if want := "ANOM_PROMISCUOUS dev=eth0 prom=256 old_prom=0 auid=0 uid=0"; out[1].Message != want {
		t.Errorf("message\n got %s\nwant %s", out[1].Message, want)
	}
}

// Same serial on two nodes is two events; non-audit lines pass through.
func TestNodesAndPassThrough(t *testing.T) {
	a := New(Config{})
	e1 := line(`type=USER_LOGIN msg=audit(1797464404.591:1): pid=1 uid=0 auid=0 msg='op=login res=success'`, t0)
	e2 := e1
	e2.Node = "r12n08"
	other := line(`Dec 16 18:00:00 r12n07 sshd[1]: Accepted publickey for alice from 10.0.0.1 port 22 ssh2`, t0)
	out := run(a, e1, e2, other)
	if len(out) != 3 || out[0].Node != "r12n07" || out[1].Node != "r12n08" || out[2].App != "sshd" {
		t.Fatalf("%+v", out)
	}
}

func TestLongArguments(t *testing.T) {
	a := New(Config{})
	out := run(a,
		line(`type=SYSCALL msg=audit(1797464700.000:700): arch=c00000b7 syscall=221 success=yes pid=1 auid=0 uid=0 exe="/usr/bin/bash"`, t0),
		line(`type=EXECVE msg=audit(1797464700.000:700): argc=2 a0="bash" a1_len=6 a1[0]="-c" a1[1]=20656368`, t0),
		line(`type=EOE msg=audit(1797464700.000:700): `, t0),
	)
	if len(out) != 1 || !strings.Contains(out[0].Message, `syscall=execve`) || out[0].Get("audit.cmd") != "bash -c ech" {
		t.Fatalf("%+v", out)
	}
}
