//go:build kafka

package kafka

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/damen-pt/flapmon/internal/module"
)

func TestSourceRecords(t *testing.T) {
	raw := json.RawMessage(`{"type":"kafka","brokers":["k:9092"],"topics":["logs.raw"],"source":"fjlab","map":{"drop":["PRIORITY"]}}`)
	src, err := newSource(raw, module.Env{})
	if err != nil {
		t.Fatal(err)
	}
	s := src.(*source)
	now := time.Now()
	// The lab's rsyslog shape: journal fields plus host/program/timestamp.
	e := s.event(&kgo.Record{Key: []byte("r1n01"), Value: []byte(`{ "_UID": "0", "_AUDIT_SESSION": "4", "PRIORITY": "6",
		"MESSAGE": "Accepted publickey for alice from 10.0.2.2 port 5 ssh2", "timestamp": "2026-12-18T12:23:15.940695+00:00",
		"host": "r1n01", "program": "sshd-session", "pid": "812", "severity": "info", "facility": "authpriv" }`)}, now)
	if e.Node != "r1n01" || e.App != "sshd-session" || e.PID != 812 || e.Source != "fjlab" || e.Severity != "info" ||
		e.Message != "Accepted publickey for alice from 10.0.2.2 port 5 ssh2" || e.Time.Year() != 2026 ||
		e.Get("_AUDIT_SESSION") != "4" || e.Get("PRIORITY") != "" {
		t.Errorf("json record: %+v", e)
	}
	// A plain syslog line, no host in it: the key names the node.
	e = s.event(&kgo.Record{Key: []byte("r2n02"), Value: []byte(`<13>kernel: link down on ib0`)}, now)
	if e.Node != "r2n02" || e.App != "kernel" || e.Source != "fjlab" {
		t.Errorf("syslog record: %+v", e)
	}
	if _, err := newSource(json.RawMessage(`{"type":"kafka","brokers":["k"],"topics":["t"],"start":"middle"}`), module.Env{}); err == nil {
		t.Error("bad start accepted")
	}
}
