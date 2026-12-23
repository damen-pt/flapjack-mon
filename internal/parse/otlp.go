package parse

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"
)

// OTLPLogs decodes an OpenTelemetry logs export request (the body of a
// POST to /v1/logs, protobuf or JSON) and calls each with one flat document
// per log record, ready for FromMap: the record's attributes, then its body,
// then the resource's attributes. A string body becomes "message", or the
// raw line when an attribute already holds the message; a map body (the
// journald receiver makes one) is merged in.
//
// The protobuf side reads only the fields Flapmon uses and skips the rest,
// so it needs no generated code.
func OTLPLogs(body []byte, protobuf bool, each func(map[string]any) error) (int, error) {
	if protobuf {
		return otlpProto(body, each)
	}
	return otlpJSON(body, each)
}

// otlpRecord is one log record before it becomes a document.
type otlpRecord struct {
	timeNano, observedNano uint64
	sevNum                 int64
	sevText                string
	body                   any
	attrs                  map[string]any
}

func (r *otlpRecord) doc(resource map[string]any) map[string]any {
	m := make(map[string]any, len(resource)+len(r.attrs)+4)
	for k, v := range r.attrs {
		m[k] = v
	}
	switch b := r.body.(type) {
	case nil:
	case string:
		// A parser (the Collector's syslog_parser) may have put the message
		// in an attribute and left the whole line as the body.
		if slices.ContainsFunc(messageKeys, func(k string) bool { _, ok := m[k]; return ok }) {
			m["event.original"] = b
		} else {
			m["message"] = b
		}
	case map[string]any:
		for k, v := range b {
			if _, ok := m[k]; !ok {
				m[k] = v
			}
		}
	default:
		m["message"] = toString(b)
	}
	// The resource describes the sender, which for a collector forwarding
	// many hosts' logs is the collector: a host, app or pid the record
	// itself carries wins over the resource's.
	for k, v := range resource {
		if _, ok := m[k]; !ok && !shadowed(k, m) {
			m[k] = v
		}
	}
	if t := r.timeNano; t > 0 || r.observedNano > 0 {
		if t == 0 {
			t = r.observedNano
		}
		if t <= math.MaxInt64 {
			m["@timestamp"] = time.Unix(0, int64(t)).UTC().Format(time.RFC3339Nano)
		}
	}
	if _, ok := m["severity"]; !ok {
		if s := otelSeverity(r.sevNum); s != "" {
			m["severity"] = s
		} else if r.sevText != "" {
			m["severity"] = r.sevText
		}
	}
	return m
}

// shadowed reports a resource key for the node, app or pid when the record
// already has a key for the same thing.
func shadowed(k string, rec map[string]any) bool {
	for _, keys := range [][]string{nodeKeys, appKeys, pidKeys} {
		if !slices.Contains(keys, k) {
			continue
		}
		for _, rk := range keys {
			if _, ok := rec[rk]; ok {
				return true
			}
		}
	}
	return false
}

// otelSeverity maps an OpenTelemetry SeverityNumber (1–24) to a syslog
// severity name.
func otelSeverity(n int64) string {
	switch {
	case n <= 0 || n > 24:
		return ""
	case n <= 8: // TRACE, DEBUG
		return "debug"
	case n <= 12:
		return "info"
	case n <= 16:
		return "warning"
	case n <= 20:
		return "err"
	}
	return "crit" // FATAL
}

// --- JSON (OTLP/HTTP with Content-Type: application/json) ---

// OTLP JSON uses lowerCamelCase names; snake_case is accepted too.
func jget(m map[string]any, camel, snake string) any {
	if v, ok := m[camel]; ok {
		return v
	}
	return m[snake]
}

func otlpJSON(body []byte, each func(map[string]any) error) (int, error) {
	var req map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil {
		return 0, err
	}
	n := 0
	for _, rl := range jlist(jget(req, "resourceLogs", "resource_logs")) {
		resource := map[string]any{}
		if res, ok := jget(rl, "resource", "resource").(map[string]any); ok {
			jattrs(res["attributes"], resource)
		}
		scopes := jlist(jget(rl, "scopeLogs", "scope_logs"))
		if len(scopes) == 0 { // before OTLP 0.19
			scopes = jlist(jget(rl, "instrumentationLibraryLogs", "instrumentation_library_logs"))
		}
		for _, sl := range scopes {
			for _, lr := range jlist(jget(sl, "logRecords", "log_records")) {
				r := otlpRecord{attrs: map[string]any{}}
				r.timeNano = juint(jget(lr, "timeUnixNano", "time_unix_nano"))
				r.observedNano = juint(jget(lr, "observedTimeUnixNano", "observed_time_unix_nano"))
				r.sevNum = jseverity(jget(lr, "severityNumber", "severity_number"))
				r.sevText, _ = jget(lr, "severityText", "severity_text").(string)
				r.body = janyValue(lr["body"])
				jattrs(lr["attributes"], r.attrs)
				if err := each(r.doc(resource)); err != nil {
					return n, err
				}
				n++
			}
		}
	}
	return n, nil
}

func jlist(v any) []map[string]any {
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func jattrs(v any, out map[string]any) {
	for _, kv := range jlist(v) {
		if k, ok := kv["key"].(string); ok && k != "" {
			out[k] = janyValue(kv["value"])
		}
	}
}

func juint(v any) uint64 {
	switch v := v.(type) {
	case string:
		n, _ := strconv.ParseUint(v, 10, 64)
		return n
	case json.Number:
		n, _ := strconv.ParseUint(v.String(), 10, 64)
		return n
	}
	return 0
}

// jseverity reads a SeverityNumber given as a number or an enum name
// ("SEVERITY_NUMBER_WARN").
func jseverity(v any) int64 {
	switch v := v.(type) {
	case json.Number:
		n, _ := v.Int64()
		return n
	case string:
		names := map[string]int64{"TRACE": 1, "DEBUG": 5, "INFO": 9, "WARN": 13, "ERROR": 17, "FATAL": 21}
		for name, n := range names {
			for i := int64(0); i < 4; i++ {
				suffix := ""
				if i > 0 {
					suffix = strconv.FormatInt(i+1, 10)
				}
				if v == "SEVERITY_NUMBER_"+name+suffix {
					return n + i
				}
			}
		}
	}
	return 0
}

// janyValue converts an OTLP AnyValue in JSON form to a Go value.
func janyValue(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if s, ok := jget(m, "stringValue", "string_value").(string); ok {
		return s
	}
	if b, ok := jget(m, "boolValue", "bool_value").(bool); ok {
		return b
	}
	switch iv := jget(m, "intValue", "int_value").(type) {
	case string:
		return json.Number(iv)
	case json.Number:
		return iv
	}
	if d, ok := jget(m, "doubleValue", "double_value").(json.Number); ok {
		return d
	}
	if a, ok := jget(m, "arrayValue", "array_value").(map[string]any); ok {
		list, _ := a["values"].([]any)
		out := make([]any, 0, len(list))
		for _, x := range list {
			out = append(out, janyValue(x))
		}
		return out
	}
	if kv, ok := jget(m, "kvlistValue", "kvlist_value").(map[string]any); ok {
		out := map[string]any{}
		jattrs(kv["values"], out)
		return out
	}
	if b, ok := jget(m, "bytesValue", "bytes_value").(string); ok {
		return b // already base64 in JSON
	}
	return nil
}

// --- protobuf (OTLP/HTTP with Content-Type: application/x-protobuf) ---
//
// Field numbers from opentelemetry/proto/logs/v1/logs.proto and
// common/v1/common.proto:
//
//	ExportLogsServiceRequest { repeated ResourceLogs resource_logs = 1; }
//	ResourceLogs  { Resource resource = 1; repeated ScopeLogs scope_logs = 2; }
//	Resource      { repeated KeyValue attributes = 1; }
//	ScopeLogs     { InstrumentationScope scope = 1; repeated LogRecord log_records = 2; }
//	LogRecord     { fixed64 time_unix_nano = 1; SeverityNumber severity_number = 2;
//	                string severity_text = 3; AnyValue body = 5; repeated KeyValue attributes = 6;
//	                fixed64 observed_time_unix_nano = 11; }
//	KeyValue      { string key = 1; AnyValue value = 2; }
//	AnyValue      { oneof: string 1, bool 2, int64 3, double 4, ArrayValue 5, KeyValueList 6, bytes 7 }
//	ArrayValue    { repeated AnyValue values = 1; }
//	KeyValueList  { repeated KeyValue values = 1; }

var errProto = errors.New("malformed protobuf")

type pb struct {
	b     []byte
	depth int
}

// next returns the next field number and wire type, ok false at the end.
func (p *pb) next() (field int, wire int, ok bool, err error) {
	if len(p.b) == 0 {
		return 0, 0, false, nil
	}
	tag, err := p.varint()
	if err != nil {
		return 0, 0, false, err
	}
	if tag>>3 == 0 || tag>>3 > math.MaxInt32 {
		return 0, 0, false, errProto
	}
	return int(tag >> 3), int(tag & 7), true, nil
}

func (p *pb) varint() (uint64, error) {
	v, n := binary.Uvarint(p.b)
	if n <= 0 {
		return 0, errProto
	}
	p.b = p.b[n:]
	return v, nil
}

func (p *pb) bytes() ([]byte, error) {
	l, err := p.varint()
	if err != nil || l > uint64(len(p.b)) {
		return nil, errProto
	}
	out := p.b[:l]
	p.b = p.b[l:]
	return out, nil
}

func (p *pb) fixed64() (uint64, error) {
	if len(p.b) < 8 {
		return 0, errProto
	}
	v := binary.LittleEndian.Uint64(p.b)
	p.b = p.b[8:]
	return v, nil
}

func (p *pb) skip(wire int) error {
	switch wire {
	case 0:
		_, err := p.varint()
		return err
	case 1:
		_, err := p.fixed64()
		return err
	case 2:
		_, err := p.bytes()
		return err
	case 5:
		if len(p.b) < 4 {
			return errProto
		}
		p.b = p.b[4:]
		return nil
	}
	return fmt.Errorf("%w: wire type %d", errProto, wire)
}

// sub returns a reader over a nested message.
func (p *pb) sub(wire int) (*pb, error) {
	if wire != 2 {
		return nil, errProto
	}
	if p.depth > 32 {
		return nil, fmt.Errorf("%w: nested too deep", errProto)
	}
	b, err := p.bytes()
	if err != nil {
		return nil, err
	}
	return &pb{b: b, depth: p.depth + 1}, nil
}

// each walks a message's fields.
func (p *pb) each(f func(field, wire int) error) error {
	for {
		field, wire, ok, err := p.next()
		if err != nil || !ok {
			return err
		}
		if err := f(field, wire); err != nil {
			return err
		}
	}
}

func otlpProto(body []byte, each func(map[string]any) error) (int, error) {
	n := 0
	req := &pb{b: body}
	err := req.each(func(field, wire int) error {
		if field != 1 {
			return req.skip(wire)
		}
		rl, err := req.sub(wire)
		if err != nil {
			return err
		}
		// The resource normally comes first, but fields may be in any order:
		// collect the scope logs and read them after.
		resource := map[string]any{}
		var scopes []*pb
		err = rl.each(func(field, wire int) error {
			switch field {
			case 1:
				res, err := rl.sub(wire)
				if err != nil {
					return err
				}
				return res.each(func(field, wire int) error {
					if field != 1 {
						return res.skip(wire)
					}
					return pbKeyValue(res, wire, resource)
				})
			case 2, 1000: // scope_logs; 1000 is the old instrumentation_library_logs
				sl, err := rl.sub(wire)
				if err != nil {
					return err
				}
				scopes = append(scopes, sl)
				return nil
			}
			return rl.skip(wire)
		})
		if err != nil {
			return err
		}
		for _, sl := range scopes {
			err := sl.each(func(field, wire int) error {
				if field != 2 {
					return sl.skip(wire)
				}
				lr, err := sl.sub(wire)
				if err != nil {
					return err
				}
				r, err := pbLogRecord(lr)
				if err != nil {
					return err
				}
				if err := each(r.doc(resource)); err != nil {
					return err
				}
				n++
				return nil
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

func pbLogRecord(p *pb) (otlpRecord, error) {
	r := otlpRecord{attrs: map[string]any{}}
	err := p.each(func(field, wire int) error {
		var err error
		switch {
		case field == 1 && wire == 1:
			r.timeNano, err = p.fixed64()
		case field == 11 && wire == 1:
			r.observedNano, err = p.fixed64()
		case field == 2 && wire == 0:
			var v uint64
			v, err = p.varint()
			r.sevNum = int64(v)
		case field == 3 && wire == 2:
			var b []byte
			b, err = p.bytes()
			r.sevText = string(b)
		case field == 5:
			var sub *pb
			if sub, err = p.sub(wire); err == nil {
				r.body, err = pbAnyValue(sub)
			}
		case field == 6:
			err = pbKeyValue(p, wire, r.attrs)
		default:
			err = p.skip(wire)
		}
		return err
	})
	return r, err
}

// pbKeyValue reads one KeyValue into out.
func pbKeyValue(p *pb, wire int, out map[string]any) error {
	kv, err := p.sub(wire)
	if err != nil {
		return err
	}
	var key string
	var val any
	err = kv.each(func(field, wire int) error {
		switch {
		case field == 1 && wire == 2:
			b, err := kv.bytes()
			key = string(b)
			return err
		case field == 2:
			sub, err := kv.sub(wire)
			if err != nil {
				return err
			}
			val, err = pbAnyValue(sub)
			return err
		}
		return kv.skip(wire)
	})
	if err == nil && key != "" {
		out[key] = val
	}
	return err
}

func pbAnyValue(p *pb) (any, error) {
	var val any
	err := p.each(func(field, wire int) error {
		switch {
		case field == 1 && wire == 2:
			b, err := p.bytes()
			val = string(b)
			return err
		case field == 2 && wire == 0:
			v, err := p.varint()
			val = v != 0
			return err
		case field == 3 && wire == 0:
			v, err := p.varint()
			val = json.Number(strconv.FormatInt(int64(v), 10))
			return err
		case field == 4 && wire == 1:
			v, err := p.fixed64()
			val = json.Number(strconv.FormatFloat(math.Float64frombits(v), 'g', -1, 64))
			return err
		case field == 5:
			arr, err := p.sub(wire)
			if err != nil {
				return err
			}
			list := []any{}
			err = arr.each(func(field, wire int) error {
				if field != 1 {
					return arr.skip(wire)
				}
				sub, err := arr.sub(wire)
				if err != nil {
					return err
				}
				v, err := pbAnyValue(sub)
				list = append(list, v)
				return err
			})
			val = list
			return err
		case field == 6:
			kvl, err := p.sub(wire)
			if err != nil {
				return err
			}
			m := map[string]any{}
			err = kvl.each(func(field, wire int) error {
				if field != 1 {
					return kvl.skip(wire)
				}
				return pbKeyValue(kvl, wire, m)
			})
			val = m
			return err
		case field == 7 && wire == 2:
			b, err := p.bytes()
			val = base64.StdEncoding.EncodeToString(b)
			return err
		}
		return p.skip(wire)
	})
	return val, err
}
