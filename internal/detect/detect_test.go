package detect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
)

var t0 = time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)

func collect() (*[]event.Finding, func(event.Finding)) {
	var out []event.Finding
	return &out, func(f event.Finding) { out = append(out, f) }
}

func build(t *testing.T, cfg string) module.Detector {
	t.Helper()
	d, err := module.Detectors.New(json.RawMessage(cfg), module.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestBuiltinRulesCompile(t *testing.T) {
	build(t, `{"type":"rules"}`)
}

func TestSSHBruteforceThreshold(t *testing.T) {
	d := build(t, `{"type":"rules"}`)
	got, emit := collect()
	for i := range 12 {
		e := event.Event{Node: "r01n02", App: "sshd", Time: t0, Received: t0.Add(time.Duration(i) * time.Second),
			Message: fmt.Sprintf("Failed password for invalid user u%d from 10.9.3.4 port %d ssh2", i, 5000+i)}
		d.Observe(&e, emit)
		if i == 8 && len(*got) != 0 {
			t.Fatal("fired before the threshold")
		}
	}
	if len(*got) != 1 {
		t.Fatalf("findings %d, want 1", len(*got))
	}
	f := (*got)[0]
	if f.Fingerprint != "rule|ssh.bruteforce|10.9.3.4" || f.Kind != event.Security || f.Severity != event.High {
		t.Errorf("finding %+v", f)
	}
	if !strings.Contains(f.Summary, "10.9.3.4: 10 failures within 1m") || !strings.Contains(f.Summary, "u9") {
		t.Errorf("summary %q", f.Summary)
	}
	// Spread over more than the window: no finding.
	d2 := build(t, `{"type":"rules"}`)
	got2, emit2 := collect()
	for i := range 12 {
		e := event.Event{Node: "n", App: "sshd", Received: t0.Add(time.Duration(i) * 10 * time.Second), Message: "Failed password for root from 10.1.1.1 port 1 ssh2"}
		d2.Observe(&e, emit2)
	}
	if len(*got2) != 0 {
		t.Errorf("slow failures fired: %v", *got2)
	}
}

func TestRuleEveryMatchAndFields(t *testing.T) {
	d := build(t, `{"type":"rules"}`)
	got, emit := collect()
	e := event.Event{Node: "r02n02", App: "kernel", Received: t0, Message: "NVRM: Xid (PCI:0000:3b:00): 79, pid=2211, GPU has fallen off the bus."}
	d.Observe(&e, emit)
	if len(*got) != 1 || (*got)[0].Summary != "NVIDIA Xid 79 on r02n02 GPU PCI:0000:3b:00" {
		t.Fatalf("got %+v", *got)
	}
	if e.Get("xid") != "79" {
		t.Errorf("named group not stored as field: %v", e.Fields)
	}
}

// Boot banners that mention machine checks are not hardware errors
// (seen in Loghub's Linux_2k.log); BlueGene/L dumps are.
func TestMCEIgnoresBootBanners(t *testing.T) {
	d := build(t, `{"type":"rules"}`)
	got, emit := collect()
	for _, msg := range []string{
		"Intel machine check architecture supported.",
		"Intel machine check reporting enabled on CPU#0.",
		"mce: [Hardware Error]: Machine check events logged",
		"MACHINE CHECK DCR read timeout (mc=e08x iar 0x00000000 lr 0xc00045a4)",
	} {
		e := event.Event{Node: "n1", App: "kernel", Received: t0, Message: msg}
		d.Observe(&e, emit)
	}
	if len(*got) != 2 {
		t.Errorf("findings %d, want 2 (not the banner): %+v", len(*got), *got)
	}
}

func TestSiteRulesOverrideAndDisable(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "site.json"), []byte(`[
		{"name":"kernel.oom","kind":"anomaly","severity":"critical","app":"^kernel$","match":"Out of memory"},
		{"name":"site.lustre","kind":"anomaly","severity":"high","match":"LustreError: (?P<code>\\S+)","summary":"Lustre error {{code}} on {{node}}"}
	]`), 0o644)
	d := build(t, fmt.Sprintf(`{"type":"rules","dir":%q,"disable":["gpu.xid"]}`, dir))
	got, emit := collect()
	for _, m := range []string{"Out of memory: Killed process 1 (x)", "LustreError: 11-0: foo", "NVRM: Xid (PCI:0000:3b:00): 79"} {
		e := event.Event{Node: "n1", App: "kernel", Received: t0, Message: m}
		d.Observe(&e, emit)
	}
	if len(*got) != 2 || (*got)[0].Severity != event.Critical || (*got)[1].Summary != "Lustre error 11-0: on n1" {
		t.Errorf("got %+v", *got)
	}
}

func TestTemplateNewLearnsThenFires(t *testing.T) {
	d := build(t, `{"type":"template.new","learn":"10m"}`)
	got, emit := collect()
	obs := func(at time.Duration, id, tmpl string) {
		e := event.Event{Node: "n1", App: "kernel", Received: t0.Add(at), TemplateID: id, Template: tmpl, Labels: map[string]string{"class": "gpu"}}
		d.Observe(&e, emit)
	}
	obs(0, "a", "boot ok here")
	obs(5*time.Minute, "b", "learned during warmup")
	obs(11*time.Minute, "a", "boot ok here")
	if len(*got) != 0 {
		t.Fatalf("fired for known templates: %v", *got)
	}
	obs(12*time.Minute, "c", "something new happened")
	obs(13*time.Minute, "c", "something new happened")
	if len(*got) != 1 || (*got)[0].Fingerprint != "template.new|gpu|c" {
		t.Fatalf("got %+v", *got)
	}
	// State round-trips.
	b, _ := d.(module.Stateful).Save()
	d2 := build(t, `{"type":"template.new","learn":"10m"}`)
	d2.(module.Stateful).Load(b)
	got2, emit2 := collect()
	e := event.Event{Node: "n1", Received: t0.Add(20 * time.Minute), TemplateID: "c", Template: "something new happened", Labels: map[string]string{"class": "gpu"}}
	d2.Observe(&e, emit2)
	if len(*got2) != 0 {
		t.Error("restored detector fired for a known template")
	}
}

func TestTemplateRateBurst(t *testing.T) {
	d := build(t, `{"type":"template.rate","warmup":5}`)
	got, emit := collect()
	add := func(minute, n int, node string) {
		for i := range n {
			e := event.Event{Node: node, App: "systemd-logind", TemplateID: "T", Template: "New session <NUM> of user <*>",
				Received: t0.Add(time.Duration(minute)*time.Minute + time.Duration(i)*time.Millisecond)}
			d.Observe(&e, emit)
		}
	}
	for m := range 15 {
		add(m, 5, fmt.Sprintf("n%d", m%3))
	}
	if len(*got) != 0 {
		t.Fatalf("fired on baseline: %v", *got)
	}
	add(15, 200, "storm")
	add(15, 3, "n1")
	d.(module.Ticker).Tick(t0.Add(17*time.Minute), emit)
	if len(*got) != 1 {
		t.Fatalf("findings %d, want 1", len(*got))
	}
	f := (*got)[0]
	if len(f.Nodes) != 1 || f.Nodes[0] != "storm" || !strings.Contains(f.Summary, "203 in 1m") {
		t.Errorf("finding %+v", f)
	}
}

func TestExecDetector(t *testing.T) {
	script := filepath.Join(t.TempDir(), "det.sh")
	os.WriteFile(script, []byte("#!/bin/sh\nwhile read line; do echo '{\"summary\":\"saw a line\",\"nodes\":[\"n1\"]}'; done\n"), 0o755)
	d := build(t, fmt.Sprintf(`{"type":"exec","cmd":[%q],"apps":["kernel"]}`, script))
	ch := make(chan event.Finding, 1)
	ctx := t.Context()
	d.(module.Starter).Start(ctx, func(f event.Finding) { ch <- f })
	e := event.Event{App: "kernel", Message: "hi"}
	d.Observe(&e, nil)
	select {
	case f := <-ch:
		if f.Summary != "saw a line" || f.Detector != "exec:"+script || f.Fingerprint == "" {
			t.Errorf("finding %+v", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no finding from exec detector")
	}
}

func TestBMCRules(t *testing.T) {
	d := build(t, `{"type":"rules"}`)
	got, emit := collect()
	for i, sev := range []string{"Critical", "Warning", "OK", "Critical"} {
		e := event.Event{Node: fmt.Sprintf("r01n0%d", i), App: "redfish", Received: t0, Message: "Fan failed",
			Fields: map[string]any{"redfish.severity": sev, "redfish.message_id": "Fan.1.0.FanFailed"}}
		d.Observe(&e, emit)
	}
	var names []string
	for _, f := range *got {
		names = append(names, f.Detector)
	}
	if strings.Join(names, ",") != "rule:bmc.critical,rule:bmc.warning,rule:bmc.critical" {
		t.Errorf("findings %v", names)
	}
	if (*got)[0].Summary != "BMC of r01n00: Fan failed" || (*got)[0].Fingerprint != (*got)[2].Fingerprint {
		t.Errorf("%+v", (*got)[0])
	}
}

// A class that joins after the others have learned gets its own quiet
// period, not an alert for every message it logs.
func TestTemplateNewLearnsPerClass(t *testing.T) {
	got, emit := collect()
	d := build(t, `{"type":"template.new","learn":"1h"}`)
	line := func(at time.Time, class, id string) {
		e := event.Event{Received: at, Time: at, Node: "n", App: "a", Template: "some fixed words " + id, TemplateID: id,
			Labels: map[string]string{"class": class}}
		d.Observe(&e, emit)
	}
	line(t0, "compute", "a")
	line(t0.Add(2*time.Hour), "compute", "b") // compute has learned: b is new
	line(t0.Add(2*time.Hour), "login", "c")   // login just appeared: learning
	line(t0.Add(3*time.Hour+time.Minute), "login", "d")
	if len(*got) != 2 || !strings.Contains((*got)[0].Summary, " b") || !strings.Contains((*got)[1].Summary, " d") {
		t.Errorf("got %v", summariesOf(*got))
	}
}

func summariesOf(fs []event.Finding) []string {
	var s []string
	for _, f := range fs {
		s = append(s, f.Summary)
	}
	return s
}

func TestTemplateNewStateMigration(t *testing.T) {
	d := build(t, `{"type":"template.new","learn":"1h"}`)
	old := fmt.Sprintf(`{"started":%q,"seen":{"compute":{"a":%d},"login":{"c":%d,"d":%d}}}`,
		t0.Format(time.RFC3339), t0.Unix(), t0.Add(5*time.Hour).Unix(), t0.Add(6*time.Hour).Unix())
	if err := d.(module.Stateful).Load([]byte(old)); err != nil {
		t.Fatal(err)
	}
	got, emit := collect()
	for _, c := range []string{"compute", "login"} {
		e := event.Event{Received: t0.Add(5*time.Hour + 30*time.Minute), Node: "n", App: "a", Template: "fixed words here " + c, TemplateID: "new-" + c, Labels: map[string]string{"class": c}}
		d.Observe(&e, emit)
	}
	// compute learned from t0; login only appeared at t0+5h and is learning.
	if len(*got) != 1 || !strings.Contains((*got)[0].Summary, "compute") {
		t.Errorf("got %v", summariesOf(*got))
	}
}

func TestSudoFailureNamesUser(t *testing.T) {
	got, emit := collect()
	d := build(t, `{"type":"rules"}`)
	e := event.Event{Time: t0, Received: t0, Node: "login01", App: "sudo",
		Message: "    dave : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/c/home/dave ; USER=root ; COMMAND=/bin/systemctl restart chronyd"}
	d.Observe(&e, emit)
	if len(*got) != 1 || !strings.Contains((*got)[0].Summary, "for dave on login01") {
		t.Errorf("got %v", summariesOf(*got))
	}
}

func TestAccessDenied(t *testing.T) {
	for msg, user := range map[string]string{
		"User alice from 10.100.1.101 not allowed because none of user's groups are listed in AllowGroups": "alice",
		"fatal: Access denied for user bob by PAM account configuration [preauth]":                         "bob",
		"pam_access(sshd:account): access denied for user `carol' from `10.100.1.101'":                     "carol",
		"Connection closed by authenticating user erin 10.100.1.101 port 40876 [preauth]":                  "erin",
		"Failed publickey for dave from 10.0.2.2 port 5 ssh2":                                              "",
	} {
		got, emit := collect()
		d := build(t, `{"type":"rules"}`)
		e := event.Event{Time: t0, Received: t0, Node: "fj-head", App: "sshd-session", Message: msg}
		d.Observe(&e, emit)
		var denied []event.Finding
		for _, f := range *got {
			if f.Detector == "rule:access.denied" {
				denied = append(denied, f)
			}
		}
		if user == "" {
			if len(denied) != 0 {
				t.Errorf("%q: %v", msg, summariesOf(denied))
			}
			continue
		}
		if len(denied) != 1 || !strings.HasPrefix(denied[0].Summary, user+" was refused a login on fj-head") {
			t.Errorf("%q: %v", msg, summariesOf(denied))
		}
	}
}

func TestSudoPAMFailureNamesUser(t *testing.T) {
	got, emit := collect()
	d := build(t, `{"type":"rules"}`)
	e := event.Event{Time: t0, Received: t0, Node: "login01", App: "sudo",
		Message: "pam_unix(sudo-i:auth): authentication failure; logname=alice uid=2001 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=alice"}
	d.Observe(&e, emit)
	if len(*got) != 1 || (*got)[0].Summary != "sudo refused or failed for alice on login01" || (*got)[0].Fingerprint != "rule|sudo.failure|login01|alice" {
		t.Errorf("got %+v", *got)
	}
}
