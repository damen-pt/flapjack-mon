package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/config"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/source"
	"github.com/damen-pt/flapmon/internal/triage"
)

func testConfig(t *testing.T) *config.Config {
	dir := t.TempDir()
	c := config.Default()
	c.StateDir = dir
	c.Alerts.DB = filepath.Join(dir, "alerts.db")
	c.Sinks = []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"type":"jsonl","path":%q}`, filepath.Join(dir, "alerts.jsonl")))}
	c.Detectors = []json.RawMessage{
		json.RawMessage(`{"type":"rules"}`),
		json.RawMessage(`{"type":"template.new","learn":"10m"}`),
		json.RawMessage(`{"type":"template.rate"}`),
	}
	return c
}

func detectors(alerts []event.Alert) []string {
	var d []string
	for _, a := range alerts {
		d = append(d, a.Detector)
	}
	slices.Sort(d)
	return d
}

// TestReplaySample runs examples/sample.log end to end: rules, new
// templates, rate bursts, dedupe, the JSON sidecar.
func TestReplaySample(t *testing.T) {
	cfg := testConfig(t)
	p, err := New(cfg, nil, Options{Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	if err := p.Replay(ctx, []module.Source{source.NewFile("../../examples/sample.log", false)}); err != nil {
		t.Fatal(err)
	}
	alerts, err := p.Store().Query(ctx, alertstore.Query{})
	if err != nil {
		t.Fatal(err)
	}
	got := detectors(alerts)
	for _, want := range []string{"rule:ssh.bruteforce", "rule:kernel.oom", "rule:gpu.xid", "template.rate", "template.new"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s alert; got %v", want, got)
		}
	}
	for _, a := range alerts {
		switch a.Detector {
		case "rule:kernel.oom":
			if len(a.Nodes) != 2 || a.Count != 2 {
				t.Errorf("OOM on two nodes should be one alert: %+v", a)
			}
		case "template.rate":
			if len(a.Nodes) != 1 || a.Nodes[0] != "r02n03" {
				t.Errorf("burst blamed %v, want r02n03", a.Nodes)
			}
		}
	}
	// The JSON sidecar has one "opened" line per alert.
	f, err := os.Open(filepath.Join(cfg.StateDir, "alerts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	opened, updated := 0, 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e event.OutboxEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil || e.Seq == 0 {
			t.Errorf("sidecar line %s: %v", sc.Text(), err)
		}
		switch e.Op {
		case "opened":
			opened++
		case "updated": // the OOM alert gaining its second node
			updated++
		default:
			t.Errorf("unexpected op %q", e.Op)
		}
	}
	if opened != len(alerts) || updated != 1 {
		t.Errorf("sidecar: %d opened, %d updated for %d alerts", opened, updated, len(alerts))
	}
	// template.new doesn't repeat what a rule already reported.
	for _, a := range alerts {
		if a.Detector == "template.new" && (strings.Contains(a.Summary, "Out of memory") || strings.Contains(a.Summary, "Xid")) {
			t.Errorf("duplicate of a rule alert: %s", a.Summary)
		}
	}
	// Context from the ring was stored with the alerts.
	full, _ := p.Store().Get(ctx, alerts[0].ID)
	if len(full.Evidence) < 2 {
		t.Errorf("alert stored without context: %d events", len(full.Evidence))
	}
}

// TestReplayWithModel checks the model's verdict lands in the store and can
// raise severity, using a fake llama-server.
func TestReplayWithModel(t *testing.T) {
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MaxTokens int `json:"max_tokens"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.MaxTokens == 1 {
			fmt.Fprintf(w, `{"choices":[{"message":{"content":"yes"},"logprobs":{"content":[{"token":"yes","logprob":%f,"top_logprobs":[{"token":"yes","logprob":%f},{"token":"no","logprob":%f}]}]}}]}`,
				math.Log(0.9), math.Log(0.9), math.Log(0.1))
			return
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"{\"severity\":\"critical\",\"category\":\"anomaly\",\"explanation\":\"model says so\",\"likely_cause\":\"x\",\"suggested_action\":\"look\",\"false_positive\":false}"}}]}`))
	}))
	defer llm.Close()
	cfg := testConfig(t)
	cfg.Triage = triage.Config{
		Backends: []triage.BackendConfig{{Name: "fake", URL: llm.URL + "/v1", Slots: 4, Models: []string{"m"}}},
		Screen:   &triage.TierConfig{Models: []string{"m"}},
		Explain:  &triage.TierConfig{Models: []string{"m"}},
	}
	p, err := New(cfg, nil, Options{Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	if err := p.Replay(ctx, []module.Source{source.NewFile("../../examples/sample.log", false)}); err != nil {
		t.Fatal(err)
	}
	alerts, _ := p.Store().Query(ctx, alertstore.Query{})
	if len(alerts) == 0 {
		t.Fatal("no alerts")
	}
	for _, a := range alerts {
		if a.Explanation != "model says so" || a.Severity != event.Critical || a.SeveritySource != "model" || !a.Advisory {
			t.Errorf("alert not reviewed: %+v", a)
		}
	}
}

// TestRunLive starts the daemon with an HTTP source, posts a Logstash batch
// and waits for the alert.
func TestRunLive(t *testing.T) {
	cfg := testConfig(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	cfg.Sources = []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"type":"http","listen":%q}`, addr))}
	p, err := New(cfg, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)

	body := `[{"@timestamp":"` + time.Now().UTC().Format(time.RFC3339) + `","host":{"name":"r09n01.cluster.local"},"process":{"name":"kernel"},"message":"NVRM: Xid (PCI:0000:3b:00): 48, pid=1, Double Bit ECC Error"}]`
	resp, err := http.Post("http://"+addr+"/v1/logstash", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	deadline := time.Now().Add(5 * time.Second)
	var alerts []event.Alert
	for time.Now().Before(deadline) {
		alerts, _ = p.Store().Query(context.Background(), alertstore.Query{Detector: "rule:gpu.xid"})
		if len(alerts) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(alerts) != 1 || alerts[0].Nodes[0] != "r09n01" {
		t.Fatalf("alerts %+v", alerts)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Shutdown wrote state and stats.
	for _, f := range []string{"stats.json", "state/miner.json", "alerts.jsonl"} {
		if _, err := os.Stat(filepath.Join(cfg.StateDir, f)); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
}

// TestReplayAuditLog replays an audit.log: records become one event per
// audit event, and the audit rules and the SELinux rule fire on them.
func TestReplayAuditLog(t *testing.T) {
	var b strings.Builder
	ts := 1797464400
	rec := func(serial int, s string) {
		fmt.Fprintf(&b, s+"\n", fmt.Sprintf("%d.%03d:%d", ts+serial/10, serial%10*100, serial))
	}
	// Someone appends to root's authorized_keys.
	rec(1, `type=SYSCALL msg=audit(%s): arch=c000003e syscall=257 success=yes exit=3 items=2 ppid=1 pid=4242 auid=1000 uid=0 comm="tee" exe="/usr/bin/tee" key="ssh"`)
	rec(1, `type=CWD msg=audit(%s): cwd="/root"`)
	rec(1, `type=PATH msg=audit(%s): item=0 name="/root/.ssh/" nametype=PARENT`)
	rec(1, `type=PATH msg=audit(%s): item=1 name=".ssh/authorized_keys" nametype=NORMAL`)
	rec(1, `type=PROCTITLE msg=audit(%s): proctitle=74656500612F2E7373682F617574686F72697A65645F6B657973`)
	rec(1, `type=EOE msg=audit(%s): `)
	// su guessing.
	for i := range 6 {
		rec(10+i, `type=USER_AUTH msg=audit(%s): pid=77 uid=1000 auid=1000 ses=3 msg='op=PAM:authentication grantors=? acct="root" exe="/usr/bin/su" hostname=? addr=? terminal=pts/0 res=failed'`)
	}
	// SELinux denials without syscall auditing: no EOE, flushed by time.
	for i := range 6 {
		rec(20+i, `type=AVC msg=audit(%s): avc:  denied  { read } for  pid=99 comm="evil" name="shadow" dev="dm-0" ino=1 scontext=u:r:t:s0 tcontext=u:object_r:shadow_t:s0 tclass=file permissive=0`)
	}
	f := filepath.Join(t.TempDir(), "audit.log")
	os.WriteFile(f, []byte(b.String()), 0o644)

	cfg := testConfig(t)
	cfg.Detectors = []json.RawMessage{json.RawMessage(`{"type":"rules"}`)}
	p, err := New(cfg, nil, Options{Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	src := source.NewFile(f, false)
	if err := p.Replay(ctx, []module.Source{src}); err != nil {
		t.Fatal(err)
	}
	if s := p.Stats(); s.Processed != 13 || s.Audit == nil || s.Audit.Records != 18 || s.Audit.Pending != 0 {
		t.Errorf("processed %d audit %+v", s.Processed, s.Audit)
	}
	alerts, err := p.Store().Query(ctx, alertstore.Query{})
	if err != nil {
		t.Fatal(err)
	}
	got := detectors(alerts)
	for _, want := range []string{"rule:audit.persistence", "rule:audit.auth_failure", "rule:selinux.denied"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s alert; got %v", want, got)
		}
	}
	for _, a := range alerts {
		if a.Detector == "rule:audit.persistence" && a.Summary != "/root/.ssh/authorized_keys changed on ? by /usr/bin/tee (login uid 1000)" {
			t.Errorf("summary %q", a.Summary)
		}
	}
}

func TestOwnLogLines(t *testing.T) {
	for app, want := range map[string]bool{"flapmon": true, "Flapmon": true, "flapmon-llama": true, "flapmon[12]": true,
		"flapmonitor": false, "flap": false, "sshd": false, "": false} {
		if own(app) != want {
			t.Errorf("own(%q) = %v", app, !want)
		}
	}
	cfg := testConfig(t)
	p, err := New(cfg, nil, Options{Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.process(event.Event{App: "flapmon", Node: "n1", Message: "msg=alert id=a-01 severity=low"})
	p.process(event.Event{App: "sshd", Node: "n1", Message: "Accepted publickey for alice"})
	if s := p.Stats(); s.Processed != 1 || s.Ignored != 1 {
		t.Errorf("processed %d ignored %d", s.Processed, s.Ignored)
	}
}

// TestPeerOutlierLogstash replays four hours of a 40-node class as a
// Logstash pipeline sends it: grok set host and program but left the whole
// syslog line in message, nodes name themselves in some lines, and one
// pipeline uses a grok without overwrite. One node starts logging link
// errors in the last hour. The headers and host names must not split
// templates per node, and only that node is reported.
func TestPeerOutlierLogstash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fleet.ndjson")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	write := func(doc map[string]any) {
		b, _ := json.Marshal(doc)
		w.Write(b)
		w.WriteByte('\n')
	}
	for m := 0; m < 240; m++ {
		at := t0.Add(time.Duration(m) * time.Minute)
		stamp := at.Format("Jan _2 15:04:05")
		for i := 1; i <= 40; i++ {
			node := fmt.Sprintf("gpu%02d", i)
			write(map[string]any{"@timestamp": at.Format(time.RFC3339), "host": map[string]any{"name": node},
				"process": map[string]any{"name": "slurmd", "pid": 2000 + i},
				"message": fmt.Sprintf("%s %s slurmd[%d]: %s: heartbeat ok, load %d.%02d", stamp, node, 2000+i, node, m%7, i)})
			if m%15 == i%15 {
				line := fmt.Sprintf("%s %s systemd[1]: Started session %d of user alice.", stamp, node, 100*m+i)
				write(map[string]any{"@timestamp": at.Format(time.RFC3339), "logsource": node, "program": "systemd",
					"message": []string{line, fmt.Sprintf("Started session %d of user alice.", 100*m+i)}})
			}
			if node == "gpu17" && m >= 200 && m%3 == 0 {
				write(map[string]any{"@timestamp": at.Format(time.RFC3339), "host": map[string]any{"name": node},
					"process": map[string]any{"name": "kernel"}, "log": map[string]any{"level": "err"},
					"message": fmt.Sprintf("%s %s kernel: mlx5_core 0000:3b:00.0: %s port 1 link down, errors %d", stamp, node, node, m)})
			}
		}
	}
	w.Flush()
	f.Close()

	cfg := testConfig(t)
	cfg.Enrich.NodePattern = `^(?P<class>gpu)\d+$`
	cfg.Detectors = []json.RawMessage{
		json.RawMessage(`{"type":"rules"}`),
		json.RawMessage(`{"type":"peer.outlier","learn":"2h"}`),
	}
	p, err := New(cfg, nil, Options{Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	if err := p.Replay(ctx, []module.Source{source.NewFile(path, false)}); err != nil {
		t.Fatal(err)
	}
	if n := p.miner.Len(); n != 3 {
		t.Errorf("want 3 templates (heartbeat, session, link), got %d", n)
	}
	alerts, err := p.Store().Query(ctx, alertstore.Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Detector != "peer.outlier" || len(alerts[0].Nodes) != 1 || alerts[0].Nodes[0] != "gpu17" {
		for _, a := range alerts {
			t.Logf("%s %v %s", a.Detector, a.Nodes, a.Summary)
		}
		t.Fatalf("want one peer.outlier alert for gpu17, got %d", len(alerts))
	}
	t.Log(alerts[0].Summary)
	if !strings.Contains(alerts[0].Summary, "Only gpu17 of 40 active gpu nodes") || !strings.Contains(alerts[0].Summary, "<NODE> port") {
		t.Errorf("summary: %s", alerts[0].Summary)
	}
}

// TestPrivilegeEscalation replays what the Flapjack lab's login node sent
// while a user attacked it, in the shape its rsyslog sends (journal fields
// plus host/program/timestamp; audit records arrive through audisp-syslog):
// a setuid program crashing over and over for alice, root setting the
// setuid bit on bash, and alice running it. Each raises a high alert that
// names alice, and her session counts the privilege change.
func TestPrivilegeEscalation(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	at := time.Date(2026, 12, 18, 19, 17, 0, 0, time.UTC)
	n := 0
	line := func(program, msg string, extra map[string]string) {
		n++
		m := map[string]string{"host": "login01", "program": program, "MESSAGE": msg, "severity": "info",
			"timestamp": at.Add(time.Duration(n) * 100 * time.Millisecond).Format(time.RFC3339Nano)}
		for k, v := range extra {
			m[k] = v
		}
		j, _ := json.Marshal(m)
		b.Write(j)
		b.WriteByte('\n')
	}
	audit := func(serial int, recs ...string) {
		stamp := fmt.Sprintf("%d.%03d:%d", at.Unix()+int64(n)/10, n%10*100, serial)
		for _, r := range recs {
			line("audisp-syslog", strings.ReplaceAll(r, "STAMP", stamp), nil)
		}
	}
	ses5 := map[string]string{"_AUDIT_SESSION": "5", "_AUDIT_LOGINUID": "2001"}
	line("systemd-logind", "New session 5 of user alice.", nil)
	line("sshd-session", "pam_unix(sshd:session): session opened for user alice(uid=2001) by alice(uid=0)", ses5)
	// The exploit: su crashes, again and again.
	for i := range 3 {
		line("systemd-coredump", fmt.Sprintf("Process %d (su) of user 2001 dumped core.", 1099+i),
			map[string]string{"COREDUMP_UID": "2001", "COREDUMP_SESSION": "5", "COREDUMP_EXE": "/usr/bin/su"})
	}
	// Ordinary crashes: a user's own program, and root's su.
	line("systemd-coredump", "Process 2000 (python3) of user 2001 dumped core.", map[string]string{"COREDUMP_UID": "2001"})
	line("systemd-coredump", "Process 2001 (su) of user 0 dumped core.", map[string]string{"COREDUMP_UID": "0"})
	// root (logged in over SSH, session 6) makes bash setuid.
	audit(601,
		`type=SYSCALL msg=audit(STAMP): arch=c00000b7 syscall=53 success=yes exit=0 a0=ffffff9c a1=aaaa a2=9ed a3=0 items=1 ppid=900 pid=901 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=6 comm="chmod" exe="/usr/bin/chmod" key="setuid_chmod"`,
		`type=CWD msg=audit(STAMP): cwd="/root"`,
		`type=PATH msg=audit(STAMP): item=0 name="/bin/bash" inode=1 dev=00:1f mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL`,
		`type=PROCTITLE msg=audit(STAMP): proctitle=63686D6F6400752B73002F62696E2F62617368`,
		`type=EOE msg=audit(STAMP): `)
	// alice runs it: euid 0, and sudo, which is expected to be setuid.
	audit(602,
		`type=SYSCALL msg=audit(STAMP): arch=c00000b7 syscall=221 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=2 ppid=1200 pid=1201 auid=2001 uid=2001 gid=2001 euid=0 suid=0 fsuid=0 egid=2001 sgid=2001 fsgid=2001 tty=pts0 ses=5 comm="bash" exe="/usr/bin/bash" key="priv_exec"`,
		`type=EXECVE msg=audit(STAMP): argc=2 a0="bash" a1="-p"`,
		`type=PATH msg=audit(STAMP): item=0 name="/usr/bin/bash" nametype=NORMAL`,
		`type=EOE msg=audit(STAMP): `)
	audit(603,
		`type=SYSCALL msg=audit(STAMP): arch=c00000b7 syscall=221 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=2 ppid=1200 pid=1301 auid=2001 uid=2001 gid=2001 euid=0 suid=0 fsuid=0 egid=2001 sgid=2001 fsgid=2001 tty=pts0 ses=5 comm="sudo" exe="/usr/bin/sudo" key="priv_exec"`,
		`type=EXECVE msg=audit(STAMP): argc=2 a0="sudo" a1="id"`,
		`type=EOE msg=audit(STAMP): `)
	line("systemd-logind", "Removed session 5.", nil)
	f := filepath.Join(dir, "login01.ndjson")
	os.WriteFile(f, []byte(b.String()), 0o644)

	cfg := testConfig(t)
	cfg.Detectors = []json.RawMessage{json.RawMessage(`{"type":"rules"}`)}
	cfg.Export.To = []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"type":"jsonl","dir":%q}`, filepath.Join(dir, "export")))}
	p, err := New(cfg, nil, Options{Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	if err := p.Replay(ctx, []module.Source{source.NewFile(f, false)}); err != nil {
		t.Fatal(err)
	}
	alerts, err := p.Store().Query(ctx, alertstore.Query{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"rule:privilege.setuid_crash": "setuid-root su crashing for alice (uid 2001) on login01: a privilege-escalation attempt?",
		"rule:audit.setuid_chmod":     `setuid/setgid bit set on /bin/bash on login01 by root (chmod u+s /bin/bash)`,
		"rule:audit.setuid_exec":      `alice ran /usr/bin/bash with root privileges through a setuid bit on login01 (bash -p)`,
	}
	for _, a := range alerts {
		w, ok := want[a.Detector]
		if !ok {
			if strings.Contains(a.Detector, "setuid") {
				t.Errorf("unexpected %s: %s", a.Detector, a.Summary)
			}
			continue
		}
		if a.Summary != w || a.Severity.String() != "high" {
			t.Errorf("%s: %s %q", a.Detector, a.Severity, a.Summary)
		}
		if a.Detector == "rule:privilege.setuid_crash" && a.Count != 3 {
			t.Errorf("crash alert count %d, want 3", a.Count)
		}
		delete(want, a.Detector)
	}
	for d := range want {
		t.Errorf("no %s alert; got %v", d, detectors(alerts))
	}
	// alice's risk climbed: medium after the second crash, high after the
	// setuid shell. root's chmod is root's, not hers.
	var levels []string
	for _, a := range alerts {
		if a.Detector == "risk" {
			levels = append(levels, a.Fingerprint)
		}
	}
	slices.Sort(levels)
	if !slices.Equal(levels, []string{"risk|alice|high", "risk|alice|medium"}) {
		t.Errorf("risk alerts %v", levels)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "export", "*", "*-activity.jsonl"))
	var found bool
	for _, path := range files {
		data, _ := os.ReadFile(path)
		for l := range strings.Lines(string(data)) {
			var s struct {
				Key, Actor string
				Privilege  int
				Commands   []string
				Rules      map[string]int
			}
			json.Unmarshal([]byte(l), &s)
			if s.Key != "login01:5" {
				continue
			}
			found = true
			if s.Actor != "alice" || s.Privilege < 1 || !slices.Contains(s.Commands, "/usr/bin/bash") ||
				s.Rules["privilege.setuid_crash"] != 3 || s.Rules["audit.setuid_exec"] != 1 {
				t.Errorf("session %+v", s)
			}
		}
	}
	if !found {
		t.Errorf("no summary for session login01:5 in %v", files)
	}
}
