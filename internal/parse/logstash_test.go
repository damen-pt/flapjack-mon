package parse

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func doc(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// What Logstash sends after common filter setups. Each must come out with
// the body as the message, so peers share templates.
func TestLogstashShapes(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	line := "Dec 17 09:59:58 r01n05 sshd[4121]: Accepted publickey for alice from 10.0.0.9 port 52814 ssh2"
	body := "Accepted publickey for alice from 10.0.0.9 port 52814 ssh2"
	cases := []struct {
		name, in string
		mp       *Mapping
	}{
		// Logstash's documented syslog example: grok into syslog_* fields,
		// the whole line left in message.
		{"grok syslog_message", `{"@timestamp":"2026-12-17T09:59:58Z","host":"10.1.0.5","message":"` + line + `",
			"syslog_timestamp":"Dec 17 09:59:58","syslog_hostname":"r01n05","syslog_program":"sshd","syslog_pid":"4121",
			"syslog_message":"` + body + `","logsource":"r01n05"}`, nil},
		// grok %{GREEDYDATA:message} without overwrite: message becomes a list.
		{"grok without overwrite", `{"@timestamp":"2026-12-17T09:59:58Z","logsource":"r01n05","program":"sshd","pid":"4121",
			"message":["` + line + `","` + body + `"]}`, nil},
		// program and host set by grok, message left whole.
		{"header left in message", `{"@timestamp":"2026-12-17T09:59:58Z","host":{"name":"r01n05"},"process":{"name":"sshd","pid":4121},
			"message":"` + line + `"}`, nil},
		// ECS syslog input (Logstash 8): already split.
		{"ecs", `{"@timestamp":"2026-12-17T09:59:58Z","host":{"hostname":"r01n05","ip":"10.1.0.5"},
			"log":{"syslog":{"appname":"sshd","procid":"4121","severity":{"name":"info"}}},"process":{"pid":4121},
			"message":"` + body + `","event":{"original":"<38>` + line + `"}}`, nil},
		// A site's own names, through the source's "map".
		{"site mapping", `{"ts":"2026-12-17T09:59:58Z","origin":{"node":"r01n05"},"svc":"sshd","text":"` + body + `",
			"host":{"name":"logstash01"},"pipeline":{"id":"main","worker":3}}`,
			&Mapping{Node: Keys{"origin.node"}, App: Keys{"svc"}, Message: Keys{"text"}, Time: Keys{"ts"}, Drop: Keys{"pipeline"}}},
	}
	for _, c := range cases {
		e := FromMapWith(doc(t, c.in), "logstash", "10.9.9.9", now, c.mp)
		if e.Node != "r01n05" || e.App != "sshd" || e.Message != body || !e.Time.Equal(now.Add(-2*time.Second)) {
			t.Errorf("%s: node %q app %q time %s message %q", c.name, e.Node, e.App, e.Time, e.Message)
		}
		if c.name != "site mapping" && c.name != "ecs" && e.Raw != line {
			t.Errorf("%s: raw %q", c.name, e.Raw)
		}
		if c.name != "site mapping" && e.PID != 4121 {
			t.Errorf("%s: pid %d", c.name, e.PID)
		}
		if _, ok := e.Fields["pipeline.id"]; ok {
			t.Errorf("%s: dropped field kept", c.name)
		}
	}

	// The header is only cut when it is about the same program or host: an
	// app that starts its own lines with a timestamp keeps them.
	e := FromMap(doc(t, `{"host":"r01n05","program":"myapp","message":"2026-12-17T09:59:58Z worker3 job: started"}`), "logstash", "", now)
	if e.Message != "2026-12-17T09:59:58Z worker3 job: started" {
		t.Errorf("own timestamp cut: %q", e.Message)
	}
}

func TestKeysJSON(t *testing.T) {
	var m Mapping
	if err := json.Unmarshal([]byte(`{"node":"beat.hostname","app":["svc","program"]}`), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Node) != 1 || m.Node[0] != "beat.hostname" || len(m.App) != 2 {
		t.Errorf("%+v", m)
	}
}
