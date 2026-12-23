package parse

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

// redfishRecord is one EventRecord of a Redfish Event (DMTF DSP0268).
// Older BMCs put Context on each record, newer ones on the event.
type redfishRecord struct {
	EventType         string          `json:"EventType"`
	EventID           string          `json:"EventId"`
	EventTimestamp    string          `json:"EventTimestamp"`
	Severity          string          `json:"Severity"`        // deprecated in Event v1.5
	MessageSeverity   string          `json:"MessageSeverity"` // OK, Warning, Critical
	Message           string          `json:"Message"`
	MessageID         string          `json:"MessageId"`
	MessageArgs       []any           `json:"MessageArgs"`
	OriginOfCondition json.RawMessage `json:"OriginOfCondition"`
	Resolution        string          `json:"Resolution"`
	Context           string          `json:"Context"`
}

// Redfish turns the body of a Redfish event POST (what a BMC sends to an
// EventService subscription's Destination) into events, one per record.
// The node is the subscription's Context when it looks like a host name,
// else the BMC's address, which enrichment can map to the node it manages.
func Redfish(body []byte, remote string, now time.Time) ([]event.Event, error) {
	var doc struct {
		Context string          `json:"Context"`
		Events  []redfishRecord `json:"Events"`
		redfishRecord
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	records := doc.Events
	if len(records) == 0 && (doc.Message != "" || doc.MessageID != "") {
		records = []redfishRecord{doc.redfishRecord} // a bare record
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("no Events in the Redfish event")
	}
	out := make([]event.Event, 0, len(records))
	for _, r := range records {
		e := event.Event{Time: now, Received: now, Source: "redfish", App: "redfish", Node: remote}
		ctx := r.Context
		if ctx == "" {
			ctx = doc.Context
		}
		if isHostName(ctx) {
			e.Node = ctx
		} else if ctx != "" {
			e.SetField("redfish.context", ctx)
		}
		if t, err := time.Parse(time.RFC3339Nano, r.EventTimestamp); err == nil {
			e.Time = t
		}
		sev := r.MessageSeverity
		if sev == "" {
			sev = r.Severity
		}
		switch strings.ToLower(sev) {
		case "critical":
			e.Severity = "crit"
		case "warning":
			e.Severity = "warning"
		case "ok", "":
			e.Severity = "info"
		default:
			e.Severity = event.NormalizeSeverity(sev)
		}
		var args []string
		for _, a := range r.MessageArgs {
			args = append(args, toString(a))
		}
		e.Message = strings.TrimSpace(r.Message)
		if e.Message == "" {
			e.Message = strings.TrimSpace(r.MessageID + " " + strings.Join(args, " "))
		}
		set := func(k, v string) {
			if v != "" {
				e.SetField("redfish."+k, v)
			}
		}
		set("message_id", r.MessageID)
		set("event_id", r.EventID)
		set("event_type", r.EventType)
		set("severity", sev)
		set("args", strings.Join(args, ", "))
		set("origin", origin(r.OriginOfCondition))
		set("resolution", r.Resolution)
		out = append(out, e)
	}
	return out, nil
}

// origin reads OriginOfCondition: {"@odata.id": "/redfish/v1/..."} or, in
// some BMCs, a plain string.
func origin(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		ID string `json:"@odata.id"`
	}
	json.Unmarshal(raw, &o)
	return o.ID
}

// isHostName accepts what can be a node name: letters, digits, '-', '_'
// and '.', no spaces.
func isHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}
