package parse

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"time"
)

// journalExport renders entries in the journal export format; values with
// a newline go out as binary fields.
func journalExport(entries ...[][2]string) []byte {
	var b bytes.Buffer
	for _, fields := range entries {
		for _, f := range fields {
			if strings.Contains(f[1], "\n") {
				b.WriteString(f[0] + "\n")
				binary.Write(&b, binary.LittleEndian, uint64(len(f[1])))
				b.WriteString(f[1] + "\n")
				continue
			}
			b.WriteString(f[0] + "=" + f[1] + "\n")
		}
		b.WriteString("\n")
	}
	return b.Bytes()
}

func TestJournalExport(t *testing.T) {
	data := journalExport(
		[][2]string{{"__CURSOR", "s=1"}, {"__REALTIME_TIMESTAMP", "1797464404553000"}, {"_HOSTNAME", "r12n07.cluster"},
			{"SYSLOG_IDENTIFIER", "sshd-session"}, {"_PID", "4121"}, {"PRIORITY", "6"}, {"SYSLOG_FACILITY", "10"},
			{"_SYSTEMD_UNIT", "sshd.service"}, {"_BOOT_ID", "abc"}, {"_TRANSPORT", "syslog"}, {"_MACHINE_ID", "m"},
			{"MESSAGE", "Accepted publickey for alice from 10.0.0.1 port 22 ssh2"}},
		[][2]string{{"__REALTIME_TIMESTAMP", "1797464405000000"}, {"_HOSTNAME", "r12n07"}, {"SYSLOG_IDENTIFIER", "kernel"},
			{"PRIORITY", "3"}, {"_TRANSPORT", "kernel"}, {"MESSAGE", "line one\nline two"}},
	)
	// The last entry may end without the blank line.
	data = bytes.TrimSuffix(data, []byte("\n"))
	var got []map[string]any
	n, err := ReadJournal(bytes.NewReader(data), func(m map[string]any) error { got = append(got, m); return nil })
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	e := FromJournal(got[0], "10.9.9.9", time.Now())
	if e.Node != "r12n07.cluster" || e.App != "sshd-session" || e.PID != 4121 || e.Severity != "info" || e.Facility != "authpriv" ||
		e.Source != "journal" || e.Message != "Accepted publickey for alice from 10.0.0.1 port 22 ssh2" {
		t.Errorf("%+v", e)
	}
	if !e.Time.Equal(time.UnixMicro(1797464404553000)) {
		t.Errorf("time %v", e.Time)
	}
	if e.Get("_SYSTEMD_UNIT") != "sshd.service" || e.Get("_BOOT_ID") != "abc" || e.Get("__CURSOR") != "" || e.Get("_MACHINE_ID") != "" {
		t.Errorf("fields %v", e.Fields)
	}
	k := FromJournal(got[1], "", time.Now())
	if k.Message != "line one\nline two" || k.App != "kernel" || k.Severity != "err" {
		t.Errorf("%+v", k)
	}
}

func TestJournalErrors(t *testing.T) {
	bad := append([]byte("MESSAGE\n"), 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0)
	if _, err := ReadJournal(bytes.NewReader(bad), func(map[string]any) error { return nil }); err == nil {
		t.Error("huge binary field accepted")
	}
	if _, err := ReadJournal(strings.NewReader("MESSAGE\n\x03\x00\x00\x00\x00\x00\x00\x00ab"), func(map[string]any) error { return nil }); err == nil {
		t.Error("truncated binary field accepted")
	}
}

const otlpJSONBody = `{"resourceLogs":[{
  "resource":{"attributes":[{"key":"host.name","value":{"stringValue":"r12n07"}},{"key":"service.name","value":{"stringValue":"slurmd"}}]},
  "scopeLogs":[{"scope":{"name":"x"},"logRecords":[
    {"timeUnixNano":"1797464404553000000","severityNumber":17,"severityText":"ERROR",
     "body":{"stringValue":"error: Node configuration differs from hardware"},
     "attributes":[{"key":"process.pid","value":{"intValue":"812"}},{"key":"job","value":{"intValue":4711}}]},
    {"observedTimeUnixNano":"1797464405000000000","severityText":"warn",
     "body":{"kvlistValue":{"values":[{"key":"MESSAGE","value":{"stringValue":"from journald"}},{"key":"_HOSTNAME","value":{"stringValue":"r12n08"}},{"key":"SYSLOG_IDENTIFIER","value":{"stringValue":"kernel"}}]}}}
  ]}]}]}`

func checkOTLP(t *testing.T, docs []map[string]any) {
	t.Helper()
	if len(docs) != 2 {
		t.Fatalf("docs %d", len(docs))
	}
	e := FromMap(docs[0], "otlp", "10.0.0.9", time.Now())
	if e.Node != "r12n07" || e.App != "slurmd" || e.PID != 812 || e.Severity != "err" ||
		e.Message != "error: Node configuration differs from hardware" || e.Get("job") != "4711" {
		t.Errorf("%+v", e)
	}
	if !e.Time.Equal(time.Unix(0, 1797464404553000000)) {
		t.Errorf("time %v", e.Time)
	}
	// A map body is merged; the record's own host wins over the resource's.
	e = FromMap(docs[1], "otlp", "", time.Now())
	if e.Node != "r12n08" || e.App != "kernel" || e.Message != "from journald" || e.Severity != "warning" {
		t.Errorf("%+v", e)
	}
	if !e.Time.Equal(time.Unix(0, 1797464405000000000)) {
		t.Errorf("time %v", e.Time)
	}
}

// The Collector's syslog_parser leaves the line as the body and puts the
// parts in attributes.
func TestOTLPParsedSyslog(t *testing.T) {
	body := `{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"collector"}}]},
	  "scopeLogs":[{"logRecords":[{"body":{"stringValue":"<38>Dec 16 18:00:00 r01n05 sshd[7]: Accepted publickey for alice"},
	  "attributes":[{"key":"hostname","value":{"stringValue":"r01n05"}},{"key":"appname","value":{"stringValue":"sshd"}},
	  {"key":"proc_id","value":{"stringValue":"7"}},{"key":"message","value":{"stringValue":"Accepted publickey for alice"}}]}]}]}]}`
	var docs []map[string]any
	if _, err := OTLPLogs([]byte(body), false, func(m map[string]any) error { docs = append(docs, m); return nil }); err != nil {
		t.Fatal(err)
	}
	e := FromMap(docs[0], "otlp", "", time.Now())
	if e.Node != "r01n05" || e.App != "sshd" || e.PID != 7 || e.Message != "Accepted publickey for alice" || !strings.HasPrefix(e.Raw, "<38>") {
		t.Errorf("%+v", e)
	}
}

func TestOTLPJSON(t *testing.T) {
	var docs []map[string]any
	if _, err := OTLPLogs([]byte(otlpJSONBody), false, func(m map[string]any) error { docs = append(docs, m); return nil }); err != nil {
		t.Fatal(err)
	}
	checkOTLP(t, docs)
}

// A tiny protobuf encoder for the test.
type pbw struct{ b []byte }

func (w *pbw) tag(field, wire int) { w.b = binary.AppendUvarint(w.b, uint64(field<<3|wire)) }
func (w *pbw) varint(field int, v uint64) {
	w.tag(field, 0)
	w.b = binary.AppendUvarint(w.b, v)
}
func (w *pbw) fixed64(field int, v uint64) {
	w.tag(field, 1)
	w.b = binary.LittleEndian.AppendUint64(w.b, v)
}
func (w *pbw) bytes(field int, b []byte) {
	w.tag(field, 2)
	w.b = binary.AppendUvarint(w.b, uint64(len(b)))
	w.b = append(w.b, b...)
}
func (w *pbw) str(field int, s string) { w.bytes(field, []byte(s)) }
func msg(f func(w *pbw)) []byte        { w := &pbw{}; f(w); return w.b }

func anyStr(s string) []byte { return msg(func(w *pbw) { w.str(1, s) }) }
func kvp(k string, v []byte) []byte {
	return msg(func(w *pbw) { w.str(1, k); w.bytes(2, v) })
}

func TestOTLPProtobuf(t *testing.T) {
	rec1 := msg(func(w *pbw) {
		w.fixed64(1, 1797464404553000000)
		w.varint(2, 17)
		w.str(3, "ERROR")
		w.bytes(5, anyStr("error: Node configuration differs from hardware"))
		w.bytes(6, kvp("process.pid", msg(func(w *pbw) { w.varint(3, 812) })))
		w.bytes(6, kvp("job", msg(func(w *pbw) { w.varint(3, 4711) })))
		w.varint(8, 1) // flags: skipped (wire type 5 in the real proto, varint here)
	})
	rec2 := msg(func(w *pbw) {
		w.fixed64(11, 1797464405000000000)
		w.str(3, "warn")
		w.bytes(5, msg(func(w *pbw) {
			w.bytes(6, msg(func(w *pbw) {
				w.bytes(1, kvp("MESSAGE", anyStr("from journald")))
				w.bytes(1, kvp("_HOSTNAME", anyStr("r12n08")))
				w.bytes(1, kvp("SYSLOG_IDENTIFIER", anyStr("kernel")))
			}))
		}))
	})
	body := msg(func(w *pbw) {
		w.bytes(1, msg(func(w *pbw) {
			// Scope logs before the resource: allowed by protobuf.
			w.bytes(2, msg(func(w *pbw) {
				w.bytes(1, msg(func(w *pbw) { w.str(1, "scope") }))
				w.bytes(2, rec1)
				w.bytes(2, rec2)
			}))
			w.bytes(1, msg(func(w *pbw) {
				w.bytes(1, kvp("host.name", anyStr("r12n07")))
				w.bytes(1, kvp("service.name", anyStr("slurmd")))
				w.bytes(1, kvp("ratio", msg(func(w *pbw) { w.fixed64(4, math.Float64bits(0.5)) })))
			}))
		}))
	})
	var docs []map[string]any
	if _, err := OTLPLogs(body, true, func(m map[string]any) error { docs = append(docs, m); return nil }); err != nil {
		t.Fatal(err)
	}
	checkOTLP(t, docs)
	if toString(docs[0]["ratio"]) != "0.5" {
		t.Errorf("double attribute %v", docs[0]["ratio"])
	}
	// Truncated input fails instead of reading past the end.
	if _, err := OTLPLogs(body[:len(body)-3], true, func(map[string]any) error { return nil }); err == nil {
		t.Error("truncated protobuf accepted")
	}
}

func TestRedfish(t *testing.T) {
	now := time.Date(2026, 12, 16, 18, 0, 0, 0, time.UTC)
	body := `{"@odata.type":"#Event.v1_7_0.Event","Id":"1","Name":"Event Array","Context":"r12n07",
	  "Events":[
	    {"EventId":"4593","EventTimestamp":"2026-12-16T17:59:58+00:00","MessageSeverity":"Critical",
	     "Message":"The power supply 1 has failed.","MessageId":"PowerSupply.1.0.PowerSupplyFailed","MessageArgs":["1"],
	     "OriginOfCondition":{"@odata.id":"/redfish/v1/Chassis/1/PowerSubsystem/PowerSupplies/1"}},
	    {"EventType":"Alert","Severity":"Warning","MessageId":"iDRAC.2.8.FAN0001","MessageArgs":["Fan 3"]}
	  ]}`
	events, err := Redfish([]byte(body), "10.1.12.7", now)
	if err != nil || len(events) != 2 {
		t.Fatalf("%v %d", err, len(events))
	}
	e := events[0]
	if e.Node != "r12n07" || e.App != "redfish" || e.Severity != "crit" || e.Message != "The power supply 1 has failed." ||
		e.Get("redfish.message_id") != "PowerSupply.1.0.PowerSupplyFailed" || e.Get("redfish.severity") != "Critical" ||
		e.Get("redfish.origin") != "/redfish/v1/Chassis/1/PowerSubsystem/PowerSupplies/1" || e.Get("redfish.args") != "1" {
		t.Errorf("%+v", e)
	}
	if !e.Time.Equal(time.Date(2026, 12, 16, 17, 59, 58, 0, time.UTC)) {
		t.Errorf("time %v", e.Time)
	}
	if e := events[1]; e.Severity != "warning" || e.Message != "iDRAC.2.8.FAN0001 Fan 3" || !e.Time.Equal(now) {
		t.Errorf("%+v", e)
	}
	// No usable context: the BMC's address is the node, the context kept.
	events, err = Redfish([]byte(`{"Context":"my subscription","Events":[{"MessageSeverity":"OK","Message":"x"}]}`), "10.1.12.7", now)
	if err != nil || events[0].Node != "10.1.12.7" || events[0].Get("redfish.context") != "my subscription" || events[0].Severity != "info" {
		t.Errorf("%v %+v", err, events)
	}
	if _, err := Redfish([]byte(`{"Events":[]}`), "", now); err == nil {
		t.Error("empty event accepted")
	}
}
