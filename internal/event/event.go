// Package event defines the shapes every Flapmon module shares: the
// normalised log Event, the Finding a detector raises, the Verdict the model
// returns, and the stored Alert.
package event

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Event is one normalised log record. Every source produces it and every
// later stage reads it, whatever the input format was.
type Event struct {
	Time       time.Time         `json:"time"`
	Received   time.Time         `json:"received"`
	Node       string            `json:"node,omitempty"`
	Source     string            `json:"source"`
	Facility   string            `json:"facility,omitempty"`
	Severity   string            `json:"severity,omitempty"` // syslog names: emerg … debug
	App        string            `json:"app,omitempty"`
	PID        int               `json:"pid,omitempty"`
	Message    string            `json:"message"`
	Template   string            `json:"template,omitempty"`
	TemplateID string            `json:"template_id,omitempty"`
	Fields     map[string]any    `json:"fields,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Raw        string            `json:"raw,omitempty"`
}

// Size approximates the event's memory footprint, for the ring's byte cap.
func (e *Event) Size() int {
	n := 160 + len(e.Node) + len(e.Source) + len(e.App) + len(e.Message) + len(e.Template) + len(e.Raw)
	for k, v := range e.Labels {
		n += len(k) + len(v) + 32
	}
	n += 64 * len(e.Fields)
	return n
}

// Get returns a field by path: "node", "app", "severity", "template_id",
// "labels.class", "fields.src_ip". Unknown paths return "".
func (e *Event) Get(path string) string {
	switch path {
	case "node":
		return e.Node
	case "app":
		return e.App
	case "source":
		return e.Source
	case "severity":
		return e.Severity
	case "facility":
		return e.Facility
	case "message":
		return e.Message
	case "template":
		return e.Template
	case "template_id":
		return e.TemplateID
	case "pid":
		if e.PID == 0 {
			return ""
		}
		return strconv.Itoa(e.PID)
	}
	if k, ok := strings.CutPrefix(path, "labels."); ok {
		return e.Labels[k]
	}
	k, ok := strings.CutPrefix(path, "fields.")
	if !ok {
		k = path
	}
	v, ok := e.Fields[k]
	if !ok && k != path {
		// Beats and Logstash put a site's own fields under "fields":
		// "fields.role" is then the key itself.
		v, ok = e.Fields[path]
	}
	if ok {
		switch v := v.(type) {
		case string:
			return v
		case nil:
			return ""
		default:
			b, _ := json.Marshal(v)
			return string(b)
		}
	}
	return ""
}

// SetField sets a field, creating the map.
func (e *Event) SetField(k string, v any) {
	if e.Fields == nil {
		e.Fields = map[string]any{}
	}
	e.Fields[k] = v
}

// Syslog severities, in numeric order.
var syslogSeverities = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

// SeverityName maps a syslog severity number to its name.
func SeverityName(n int) string {
	if n < 0 || n >= len(syslogSeverities) {
		return ""
	}
	return syslogSeverities[n]
}

// SeverityRank maps a severity name (or common alias) to its syslog number;
// lower is worse. Unknown returns 6 (info).
func SeverityRank(s string) int {
	switch strings.ToLower(s) {
	case "emerg", "emergency", "panic", "0":
		return 0
	case "alert", "1":
		return 1
	case "crit", "critical", "fatal", "2":
		return 2
	case "err", "error", "3":
		return 3
	case "warning", "warn", "4":
		return 4
	case "notice", "5":
		return 5
	case "debug", "trace", "7":
		return 7
	}
	return 6
}

// NormalizeSeverity turns aliases ("ERROR", "warn", "3") into syslog names.
func NormalizeSeverity(s string) string {
	if s == "" {
		return ""
	}
	return SeverityName(SeverityRank(s))
}

// Kind is what a finding is about.
type Kind string

const (
	Anomaly  Kind = "anomaly"
	Config   Kind = "config"
	Security Kind = "security"
)

// Level is an alert severity. It's ordered, so a floor can be enforced.
type Level int

const (
	Unknown Level = iota
	Low
	Medium
	High
	Critical
)

var levelNames = []string{"unknown", "low", "medium", "high", "critical"}

func (l Level) String() string {
	if l < 0 || int(l) >= len(levelNames) {
		return "unknown"
	}
	return levelNames[l]
}

func ParseLevel(s string) (Level, error) {
	for i, n := range levelNames {
		if strings.EqualFold(s, n) {
			return Level(i), nil
		}
	}
	return Unknown, fmt.Errorf("unknown severity %q (low, medium, high, critical)", s)
}

func (l Level) MarshalJSON() ([]byte, error) { return json.Marshal(l.String()) }

func (l *Level) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := ParseLevel(s)
	*l = v
	return err
}

// Finding is what a detector raises: something worth a look.
type Finding struct {
	Time        time.Time         `json:"time"`
	Kind        Kind              `json:"kind"`
	Detector    string            `json:"detector"`
	Fingerprint string            `json:"fingerprint"` // what makes two findings "the same alert"
	Severity    Level             `json:"severity"`
	Score       float64           `json:"score"`
	Count       int64             `json:"count,omitempty"` // occurrences folded into this finding (0 means 1)
	Nodes       []string          `json:"nodes"`
	Summary     string            `json:"summary"`
	Labels      map[string]string `json:"labels,omitempty"`
	Evidence    []Event           `json:"evidence,omitempty"`
}

// Verdict is the model's review of a finding.
type Verdict struct {
	Severity        Level   `json:"severity"`
	Category        string  `json:"category,omitempty"`
	Explanation     string  `json:"explanation"`
	LikelyCause     string  `json:"likely_cause,omitempty"`
	SuggestedAction string  `json:"suggested_action,omitempty"`
	FalsePositive   bool    `json:"false_positive"`
	Model           string  `json:"model,omitempty"`  // model@backend that wrote the explanation
	Screen          float64 `json:"screen,omitempty"` // screen tier's probability the finding is real
	ScreenModel     string  `json:"screen_model,omitempty"`
	// Injection: the log text looks like it is addressed to the reviewing
	// model. The alert can't then be called a false positive.
	Injection      bool     `json:"injection,omitempty"`
	InjectionScore float64  `json:"injection_score,omitempty"` // injection check's probability
	InjectionMatch string   `json:"injection_match,omitempty"` // pattern that matched, if any
	ReviewModel    string   `json:"review_model,omitempty"`    // second opinion's model@backend
	Escalated      []string `json:"escalated,omitempty"`       // why it went to the second opinion
	// Steps are the look-ups the second opinion made while investigating.
	Steps []string `json:"steps,omitempty"`
	// History is how many similar past alerts the model was shown.
	History int `json:"history,omitempty"`
	// Group is set when one review covered several alerts of an incident.
	Group int `json:"group,omitempty"`
	// Shadow holds candidate models' verdicts on the same input. They never
	// change the alert; flapmon alerts accuracy scores them.
	Shadow []ShadowVerdict `json:"shadow,omitempty"`
}

// ShadowVerdict is a candidate model's answer, kept for comparison.
type ShadowVerdict struct {
	Model         string `json:"model"`
	Severity      Level  `json:"severity"`
	FalsePositive bool   `json:"false_positive"`
	Millis        int64  `json:"ms"`
	Error         string `json:"error,omitempty"`
}

// Precedent is a similar past alert and what the admins did with it,
// shown to the model as a hint.
type Precedent struct {
	ID            string    `json:"id"`
	Summary       string    `json:"summary"`
	Seen          time.Time `json:"seen"`
	State         State     `json:"state"`
	Labels        []string  `json:"labels,omitempty"`
	Note          string    `json:"note,omitempty"`
	FalsePositive *bool     `json:"model_false_positive,omitempty"`
}

// Review states of an alert.
const (
	ReviewPending = "pending" // stored first, the model's verdict follows
	ReviewDone    = "done"
	ReviewFailed  = "failed"
	ReviewSkipped = "skipped" // the review queue was full
)

// State is where an alert is in its lifecycle.
type State string

const (
	Open     State = "open"
	Acked    State = "acked"
	Muted    State = "muted"
	Resolved State = "resolved"
)

func ParseState(s string) (State, error) {
	switch st := State(strings.ToLower(s)); st {
	case Open, Acked, Muted, Resolved:
		return st, nil
	}
	return "", fmt.Errorf("unknown state %q (open, acked, muted, resolved)", s)
}

// Alert is a stored, deduplicated finding with its verdict.
type Alert struct {
	ID              string    `json:"id"`
	Fingerprint     string    `json:"fingerprint"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	Count           int64     `json:"count"`
	State           State     `json:"state"`
	Severity        Level     `json:"severity"`
	SeveritySource  string    `json:"severity_src"` // rule | detector | model
	Kind            Kind      `json:"kind"`
	Detector        string    `json:"detector"`
	Nodes           []string  `json:"nodes"`
	Summary         string    `json:"summary"`
	Explanation     string    `json:"explanation,omitempty"`
	SuggestedAction string    `json:"suggested_action,omitempty"`
	Model           string    `json:"model,omitempty"`
	Advisory        bool      `json:"advisory"`           // true when text came from a model
	Review          string    `json:"review,omitempty"`   // pending | done | failed | skipped; empty without triage
	Incident        string    `json:"incident,omitempty"` // alerts that look related share one
	Runbook         string    `json:"runbook,omitempty"`
	Finding         *Finding  `json:"finding,omitempty"`
	Verdict         *Verdict  `json:"verdict,omitempty"`
	Evidence        []Event   `json:"evidence,omitempty"`
	Notes           []Note    `json:"notes,omitempty"`
}

// Note is an admin action on an alert: ack, mute, resolve, reopen or a
// label. Notes are also the labels used to tune models.
type Note struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Text   string    `json:"text,omitempty"`
}

// OutboxEntry is one alert change, in order. The JSON sidecar and every
// other sink read these.
type OutboxEntry struct {
	Seq     int64           `json:"seq"`
	Op      string          `json:"op"` // opened | updated | reviewed | acked | muted | resolved | reopened | labelled
	Time    time.Time       `json:"time"`
	AlertID string          `json:"-"`
	Alert   json.RawMessage `json:"alert"`
}
