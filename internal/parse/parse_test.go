package parse

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)

func TestSyslogFormats(t *testing.T) {
	tests := []struct {
		name, line                    string
		node, app, msg, sev, facility string
		pid                           int
		wantTime                      string
	}{
		{
			name: "rfc5424 with structured data",
			line: `<86>1 2026-12-13T08:41:07.512Z r12n07.cluster sshd 4121 ID47 [meta x="1\]" y="2"] Failed password for root from 10.9.3.4 port 52814 ssh2`,
			node: "r12n07.cluster", app: "sshd", pid: 4121, sev: "info", facility: "authpriv",
			msg: "Failed password for root from 10.9.3.4 port 52814 ssh2", wantTime: "2026-12-13T08:41:07.512Z",
		},
		{
			name: "rfc5424 no sd",
			line: `<14>1 2026-12-13T08:00:00+00:00 n1 app - - - hello world`,
			node: "n1", app: "app", sev: "info", facility: "user", msg: "hello world", wantTime: "2026-12-13T08:00:00Z",
		},
		{
			name: "rfc3164",
			line: `<38>Dec 13 08:41:07 r01n02 sshd[123]: Accepted publickey for alice`,
			node: "r01n02", app: "sshd", pid: 123, sev: "info", facility: "auth", msg: "Accepted publickey for alice", wantTime: "2026-12-13T08:41:07Z",
		},
		{
			name: "rsyslog forward format",
			line: `<3>2026-12-13T08:41:07.123456+00:00 r01n02 kernel: Out of memory: Killed process 1 (x)`,
			node: "r01n02", app: "kernel", sev: "err", facility: "kern", msg: "Out of memory: Killed process 1 (x)", wantTime: "2026-12-13T08:41:07.123456Z",
		},
		{
			name: "messages file line, no pri",
			line: `Dec 13 08:00:00 r02n04 CRON[39608]: (root) CMD (run-parts)`,
			node: "r02n04", app: "CRON", pid: 39608, msg: "(root) CMD (run-parts)", wantTime: "2026-12-13T08:00:00Z",
		},
		{
			name: "single digit day",
			line: `<13>Dec  3 08:00:00 n1 systemd[1]: Started foo.service.`,
			node: "n1", app: "systemd", pid: 1, sev: "notice", facility: "user", msg: "Started foo.service.", wantTime: "2026-12-03T08:00:00Z",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, ok := Syslog(tc.line, now)
			if !ok {
				t.Fatal("not recognised")
			}
			if e.Node != tc.node || e.App != tc.app || e.PID != tc.pid || e.Message != tc.msg || e.Severity != tc.sev || e.Facility != tc.facility {
				t.Errorf("got node=%q app=%q pid=%d sev=%q fac=%q msg=%q", e.Node, e.App, e.PID, e.Severity, e.Facility, e.Message)
			}
			if got := e.Time.UTC().Format(time.RFC3339Nano); got != tc.wantTime {
				t.Errorf("time %s, want %s", got, tc.wantTime)
			}
		})
	}
	e, _ := Syslog(`<86>1 2026-12-13T08:41:07Z n sshd 1 - [meta x="1\]" y="2"] m`, now)
	if e.Get("meta.x") != "1]" || e.Get("meta.y") != "2" {
		t.Errorf("structured data: %v", e.Fields)
	}
}

func TestBSDYearRollover(t *testing.T) {
	jan := time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	e, _ := Syslog("Dec 31 23:59:00 n1 app: x", jan)
	if e.Time.Year() != 2026 {
		t.Errorf("year %d, want 2026", e.Time.Year())
	}
}

func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestFromMapLogstashECS(t *testing.T) {
	m := decode(t, `{"@timestamp":"2026-12-13T08:41:07.000Z","@version":"1","message":"Failed password for admin from 10.0.0.1",
		"host":{"name":"r12n07","ip":["10.99.12.7"]},"process":{"name":"sshd","pid":4121},
		"log":{"syslog":{"severity":{"name":"warning"},"facility":{"name":"authpriv"}}},
		"event":{"original":"<86>raw line"},"user":{"name":"admin"},"tags":["grokked"]}`)
	e := FromMap(m, "logstash", "10.1.1.1", now)
	if e.Node != "r12n07" || e.App != "sshd" || e.PID != 4121 || e.Severity != "warning" || e.Facility != "authpriv" {
		t.Errorf("got %+v", e)
	}
	if e.Raw != "<86>raw line" || e.Source != "logstash" {
		t.Errorf("raw/source: %q %q", e.Raw, e.Source)
	}
	if e.Get("user.name") != "admin" || e.Fields["@version"] != nil {
		t.Errorf("fields: %v", e.Fields)
	}
}

func TestFromMapLogstashLegacy(t *testing.T) {
	m := decode(t, `{"@timestamp":"2026-12-13T08:41:07.000Z","host":"10.99.1.2","logsource":"r01n02","program":"kernel","pid":"0","message":"NVRM: Xid 79","severity":3}`)
	e := FromMap(m, "logstash", "", now)
	if e.Node != "r01n02" || e.App != "kernel" || e.Severity != "err" {
		t.Errorf("got %+v", e)
	}
}

func TestFromMapRawSyslogInMessage(t *testing.T) {
	m := decode(t, `{"@timestamp":"2026-12-13T08:41:07.000Z","host":"10.99.1.2","message":"<38>Dec 13 08:41:07 r01n02 sshd[123]: Accepted publickey for alice"}`)
	e := FromMap(m, "logstash", "", now)
	if e.Node != "10.99.1.2" || e.App != "sshd" || e.PID != 123 || e.Message != "Accepted publickey for alice" {
		t.Errorf("got %+v", e)
	}
	// Without a host field, the syslog header names the node.
	m = decode(t, `{"message":"<38>Dec 13 08:41:07 r01n02 sshd[123]: hi"}`)
	if e := FromMap(m, "http", "", now); e.Node != "r01n02" {
		t.Errorf("node %q", e.Node)
	}
}

func TestLineJSON(t *testing.T) {
	e := Line(`{"MESSAGE":"hello","_HOSTNAME":"n9","SYSLOG_IDENTIFIER":"app","PRIORITY":"3","__REALTIME_TIMESTAMP":"1797150067000000"}`, "file", now)
	if e.Node != "n9" || e.App != "app" || e.Severity != "err" || e.Message != "hello" || e.Time.Year() != 2026 {
		t.Errorf("journald export: %+v", e)
	}
}
