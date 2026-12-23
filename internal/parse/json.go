package parse

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

// Candidate keys, most specific first. They cover Logstash in legacy and ECS
// modes, Fluent Bit, Vector, journald export fields, OpenTelemetry
// attributes and plain JSON.
var (
	timeKeys     = []string{"@timestamp", "timestamp", "time", "__REALTIME_TIMESTAMP", "ts"}
	nodeKeys     = []string{"host.name", "host.hostname", "logsource", "hostname", "node", "host", "log.syslog.hostname", "_HOSTNAME", "agent.hostname"}
	messageKeys  = []string{"message", "msg", "MESSAGE", "log"}
	appKeys      = []string{"process.name", "log.syslog.appname", "program", "app", "appname", "syslog_program", "SYSLOG_IDENTIFIER", "ident", "_COMM", "service.name"}
	pidKeys      = []string{"process.pid", "pid", "syslog_pid", "SYSLOG_PID", "_PID", "proc_id"}
	severityKeys = []string{"log.syslog.severity.name", "log.syslog.severity.code", "log.level", "severity", "level", "syslog_severity", "syslog_severity_code", "PRIORITY"}
	facilityKeys = []string{"log.syslog.facility.name", "log.syslog.facility.code", "facility", "syslog_facility", "syslog_facility_code", "SYSLOG_FACILITY"}
	rawKeys      = []string{"event.original", "raw"}
	// Message bodies a grok filter extracted while leaving the whole line
	// in "message" (the pattern in Logstash's own syslog example). They win
	// over "message", which becomes the raw line.
	bodyKeys = []string{"syslog_message", "system.syslog.message", "system.auth.message"}
	// Bookkeeping fields dropped rather than kept in Fields.
	dropKeys = []string{"@version", "event.original", "host.name", "host.hostname"}
)

// Keys is one or more field names; JSON takes a string or a list.
type Keys []string

func (k *Keys) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*k = Keys{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*k = many
	return nil
}

// Mapping names the fields a site's own pre-processing (grok, mutate,
// rename, an ECS pipeline) put an event's parts in. Named fields are tried
// before the built-in guesses, in order; dotted names reach into nested
// objects ("beat.hostname"). Drop lists fields not worth keeping.
type Mapping struct {
	Time     Keys `json:"time,omitempty"`
	Node     Keys `json:"node,omitempty"`
	Message  Keys `json:"message,omitempty"`
	App      Keys `json:"app,omitempty"`
	PID      Keys `json:"pid,omitempty"`
	Severity Keys `json:"severity,omitempty"`
	Facility Keys `json:"facility,omitempty"`
	Raw      Keys `json:"raw,omitempty"`
	Drop     Keys `json:"drop,omitempty"`
}

func keys(site Keys, builtin []string) []string {
	if len(site) == 0 {
		return builtin
	}
	return append(slices.Clone(site), builtin...)
}

// FromMap turns one JSON document into an event. source names where it came
// from ("logstash", "http"); remote is the sender's address, used as the node
// when the document has no host.
func FromMap(m map[string]any, source, remote string, now time.Time) event.Event {
	return FromMapWith(m, source, remote, now, nil)
}

// FromMapWith is FromMap with a site's field mapping (nil for none).
//
// Documents from Logstash and its kin arrive already processed, and the
// processing changes where things are:
//   - grok without "overwrite" turns "message" into a list: the line, then
//     the body it extracted. The body is the message; the line is raw.
//   - grok into syslog_message (Logstash's own example) leaves the whole
//     line in "message": syslog_message is the message.
//   - a pipeline that sets program/host from a grok but keeps the whole line
//     in "message" leaves the syslog header in it; the header is cut off
//     when its host or program agrees with the fields.
//
// Headers left in messages break templates: the timestamp and host differ
// on every line and every node, so peers never share a template.
func FromMapWith(m map[string]any, source, remote string, now time.Time, mp *Mapping) event.Event {
	if mp == nil {
		mp = &Mapping{}
	}
	flat := map[string]any{}
	flatten("", m, flat)

	e := event.Event{Source: source, Received: now}
	take := func(keys []string) (any, bool) {
		for _, k := range keys {
			if v, ok := flat[k]; ok && v != nil && v != "" {
				delete(flat, k)
				return v, true
			}
		}
		return nil, false
	}

	if v, ok := take(keys(mp.Time, timeKeys)); ok {
		e.Time = toTime(v, now)
	}
	if v, ok := take(keys(mp.Node, nodeKeys)); ok {
		e.Node = toString(v)
	}
	var line string // the whole line, when the message is a part of it
	if v, ok := take(keys(mp.Message, bodyKeys)); ok {
		e.Message = toString(v)
		if l, ok := take(messageKeys); ok {
			line = toString(l)
		}
	} else if v, ok := take(messageKeys); ok {
		if list, ok := v.([]any); ok && len(list) > 1 {
			line, e.Message = toString(list[0]), toString(list[len(list)-1])
		} else {
			e.Message = toString(v)
		}
	}
	if v, ok := take(keys(mp.App, appKeys)); ok {
		e.App = toString(v)
	}
	if v, ok := take(keys(mp.PID, pidKeys)); ok {
		e.PID, _ = strconv.Atoi(toString(v))
	}
	if v, ok := take(keys(mp.Severity, severityKeys)); ok {
		e.Severity = event.NormalizeSeverity(toString(v))
	}
	if v, ok := take(keys(mp.Facility, facilityKeys)); ok {
		s := toString(v)
		if n, err := strconv.Atoi(s); err == nil {
			s = FacilityName(n)
		}
		e.Facility = s
	}
	if v, ok := take(keys(mp.Raw, rawKeys)); ok {
		e.Raw = toString(v)
	}
	if e.Raw == "" {
		e.Raw = line
	}
	for _, k := range dropKeys {
		delete(flat, k)
	}
	for _, k := range mp.Drop {
		for f := range flat {
			if f == k || strings.HasPrefix(f, k+".") {
				delete(flat, f)
			}
		}
	}

	// The program is known but the message still starts with a syslog
	// header: cut it off when it is about the same program or host.
	if e.App != "" && e.Message != "" {
		if se, ok := Syslog(e.Message, now); ok && !se.Time.Equal(now) && se.Message != "" &&
			(strings.EqualFold(se.App, e.App) || (e.Node != "" && strings.EqualFold(se.Node, e.Node))) {
			if e.Raw == "" {
				e.Raw = e.Message
			}
			e.Message = se.Message
			if e.PID == 0 {
				e.PID = se.PID
			}
		}
	}

	// A forwarder that ships raw syslog lines (Logstash tcp input without a
	// grok filter) puts the whole line in "message"; parse it.
	if e.App == "" && e.Message != "" {
		if se, ok := Syslog(e.Message, now); ok && (se.App != "" || se.Node != "") {
			if e.Raw == "" {
				e.Raw = e.Message
			}
			e.Message = se.Message
			e.App = se.App
			if e.PID == 0 {
				e.PID = se.PID
			}
			if e.Node == "" {
				e.Node = se.Node
			}
			if e.Time.IsZero() {
				e.Time = se.Time
			}
			if e.Severity == "" {
				e.Severity = se.Severity
			}
			if e.Facility == "" {
				e.Facility = se.Facility
			}
		}
	}

	if e.Node == "" {
		e.Node = remote
	}
	if e.Time.IsZero() {
		e.Time = now
	}
	if len(flat) > 0 {
		e.Fields = flat
	}
	return e
}

// flatten turns nested objects into dotted keys; arrays and scalars stay.
func flatten(prefix string, m map[string]any, out map[string]any) {
	for k, v := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			flatten(key, sub, out)
			continue
		}
		out[key] = v
	}
}

func toString(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case []any:
		if len(v) > 0 {
			return toString(v[0])
		}
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func toTime(v any, now time.Time) time.Time {
	s := toString(v)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		switch {
		case f > 1e17: // nanoseconds
			return time.Unix(0, int64(f))
		case f > 1e14: // microseconds (journald __REALTIME_TIMESTAMP)
			return time.UnixMicro(int64(f))
		case f > 1e11: // milliseconds
			return time.UnixMilli(int64(f))
		case f > 1e8: // seconds, maybe fractional
			sec := int64(f)
			return time.Unix(sec, int64((f-float64(sec))*1e9))
		}
	}
	return now
}

// Line parses one line of text from a file or a raw stream: JSON if it looks
// like a JSON object, syslog otherwise.
func Line(line, source string, now time.Time) event.Event {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "{") {
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(t))
		dec.UseNumber()
		if dec.Decode(&m) == nil {
			return FromMap(m, source, "", now)
		}
	}
	e, _ := Syslog(line, now)
	e.Source = source
	return e
}
