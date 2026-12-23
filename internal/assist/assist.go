// Package assist is the read-only toolbox behind flapmon mcp and flapmon
// ask: alerts, incidents and stats from the alert store, and recent raw
// lines from the daemon's API when it runs one. Nothing here changes an
// alert.
package assist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/triage"
	"github.com/damen-pt/flapmon/internal/units"
)

type Toolbox struct {
	Store alertstore.Store
	API   string // daemon API base URL, e.g. http://127.0.0.1:8515 ("" if none)
	Token string
	HTTP  *http.Client
}

func since(s string, def time.Duration) time.Time {
	if d, err := units.ParseDuration(s); err == nil && s != "" {
		return time.Now().Add(-d)
	}
	return time.Now().Add(-def)
}

func schema(props string, required ...string) json.RawMessage {
	req, _ := json.Marshal(required)
	if len(required) == 0 {
		req = []byte("[]")
	}
	return json.RawMessage(`{"type":"object","properties":{` + props + `},"required":` + string(req) + `}`)
}

// brief is an alert without its finding and evidence, for lists.
type brief struct {
	ID        string      `json:"id"`
	LastSeen  time.Time   `json:"last_seen"`
	Severity  event.Level `json:"severity"`
	State     event.State `json:"state"`
	Kind      event.Kind  `json:"kind"`
	Detector  string      `json:"detector"`
	Count     int64       `json:"count"`
	Nodes     []string    `json:"nodes"`
	Summary   string      `json:"summary"`
	Incident  string      `json:"incident,omitempty"`
	Review    string      `json:"review,omitempty"`
	Model     string      `json:"model_explanation,omitempty"`
	FalsePos  bool        `json:"model_false_positive,omitempty"`
	Injection bool        `json:"injection_suspected,omitempty"`
}

func briefs(as []event.Alert) []brief {
	out := make([]brief, 0, len(as))
	for _, a := range as {
		b := brief{ID: a.ID, LastSeen: a.LastSeen, Severity: a.Severity, State: a.State, Kind: a.Kind, Detector: a.Detector,
			Count: a.Count, Nodes: a.Nodes[:min(len(a.Nodes), 10)], Summary: a.Summary, Incident: a.Incident, Review: a.Review,
			Model: a.Explanation}
		if a.Verdict != nil {
			b.FalsePos, b.Injection = a.Verdict.FalsePositive, a.Verdict.Injection
		}
		out = append(out, b)
	}
	return out
}

// Tools lists the toolbox's functions.
func (t *Toolbox) Tools() []triage.Tool {
	tools := []triage.Tool{
		{Name: "list_alerts", Description: "List alerts, newest first. Defaults: open and acked, last 24h.",
			Parameters: schema(`"since":{"type":"string","description":"e.g. 8h, 7d"},"state":{"type":"string","description":"open, acked, muted, resolved or all"},"min_severity":{"type":"string"},"node":{"type":"string","description":"node glob"},"detector":{"type":"string","description":"detector glob"},"limit":{"type":"integer"}`),
			Call:       t.listAlerts},
		{Name: "get_alert", Description: "One alert in full: verdict, nodes, evidence, context lines and admin notes.",
			Parameters: schema(`"id":{"type":"string"}`, "id"), Call: t.getAlert},
		{Name: "search_alerts", Description: "Full-text search over alert summaries and explanations.",
			Parameters: schema(`"text":{"type":"string"},"limit":{"type":"integer"}`, "text"), Call: t.searchAlerts},
		{Name: "incidents", Description: "Groups of related alerts (same rule on many nodes, same Slurm job or switch).",
			Parameters: schema(`"since":{"type":"string"},"min_alerts":{"type":"integer"}`), Call: t.incidents},
		{Name: "alert_stats", Description: "Count alerts grouped by detector, node, kind, severity, state, incident, day or hour.",
			Parameters: schema(`"by":{"type":"string","description":"comma-separated"},"since":{"type":"string"}`), Call: t.stats},
		{Name: "model_accuracy", Description: "How each triage model's verdicts compare with the admins' labels.",
			Parameters: schema(`"since":{"type":"string"}`), Call: t.accuracy},
	}
	if t.API != "" {
		tools = append(tools,
			triage.Tool{Name: "node_logs", Description: "Recent raw log lines from one node (the daemon keeps the last hour or so).",
				Parameters: schema(`"node":{"type":"string"},"minutes":{"type":"integer","description":"± minutes around at (1-120, default 10)"},"grep":{"type":"string"},"at":{"type":"string","description":"RFC 3339 time (default now)"}`, "node"),
				Call:       t.nodeLogs},
			triage.Tool{Name: "peer_count", Description: "How many recent lines containing a text each node logged: one node or the whole cluster?",
				Parameters: schema(`"text":{"type":"string"},"minutes":{"type":"integer","description":"± minutes around at (1-120, default 10)"},"at":{"type":"string","description":"RFC 3339 time (default now)"}`, "text"),
				Call:       t.peerCount})
	}
	return tools
}

type args struct {
	Since       string `json:"since"`
	State       string `json:"state"`
	MinSeverity string `json:"min_severity"`
	Node        string `json:"node"`
	Detector    string `json:"detector"`
	Limit       int    `json:"limit"`
	ID          string `json:"id"`
	Text        string `json:"text"`
	MinAlerts   int    `json:"min_alerts"`
	By          string `json:"by"`
	Minutes     int    `json:"minutes"`
	Grep        string `json:"grep"`
	At          string `json:"at"`
}

func parse(raw json.RawMessage) args {
	var a args
	json.Unmarshal(raw, &a)
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	return a
}

func (t *Toolbox) listAlerts(ctx context.Context, raw json.RawMessage) (any, error) {
	a := parse(raw)
	q := alertstore.Query{Since: since(a.Since, 24*time.Hour), Limit: a.Limit, Detector: a.Detector}
	switch a.State {
	case "", "active":
		q.States = []event.State{event.Open, event.Acked}
	case "all":
	default:
		st, err := event.ParseState(a.State)
		if err != nil {
			return nil, err
		}
		q.States = []event.State{st}
	}
	if a.MinSeverity != "" {
		l, err := event.ParseLevel(a.MinSeverity)
		if err != nil {
			return nil, err
		}
		q.MinSeverity = l
	}
	if a.Node != "" {
		q.Nodes = []string{a.Node}
	}
	as, err := t.Store.Query(ctx, q)
	return briefs(as), err
}

func (t *Toolbox) getAlert(ctx context.Context, raw json.RawMessage) (any, error) {
	a, err := t.Store.Get(ctx, parse(raw).ID)
	if err != nil {
		return nil, err
	}
	if len(a.Evidence) > 40 {
		a.Evidence = a.Evidence[:40]
	}
	return a, nil
}

func (t *Toolbox) searchAlerts(ctx context.Context, raw json.RawMessage) (any, error) {
	a := parse(raw)
	if a.Text == "" {
		return nil, errors.New("text is required")
	}
	as, err := t.Store.Query(ctx, alertstore.Query{Text: a.Text, Limit: a.Limit})
	return briefs(as), err
}

func (t *Toolbox) incidents(ctx context.Context, raw json.RawMessage) (any, error) {
	a := parse(raw)
	return t.Store.Incidents(ctx, since(a.Since, 24*time.Hour), max(a.MinAlerts, 2))
}

func (t *Toolbox) stats(ctx context.Context, raw json.RawMessage) (any, error) {
	a := parse(raw)
	by := strings.Split(a.By, ",")
	if a.By == "" {
		by = []string{"detector"}
	}
	return t.Store.Stats(ctx, since(a.Since, 7*24*time.Hour), by)
}

func (t *Toolbox) accuracy(ctx context.Context, raw json.RawMessage) (any, error) {
	outs, err := t.Store.Outcomes(ctx, since(parse(raw).Since, 30*24*time.Hour))
	if err != nil {
		return nil, err
	}
	return alertstore.Score(outs), nil
}

func (t *Toolbox) get(ctx context.Context, path string, q url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(t.API, "/")+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	if t.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
	}
	c := t.HTTP
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("daemon api: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return fmt.Errorf("daemon api: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func window(a args) url.Values {
	q := url.Values{}
	if a.Minutes > 0 {
		q.Set("minutes", fmt.Sprint(a.Minutes))
	}
	if a.At != "" {
		q.Set("at", a.At)
	}
	return q
}

func (t *Toolbox) nodeLogs(ctx context.Context, raw json.RawMessage) (any, error) {
	a := parse(raw)
	q := window(a)
	q.Set("node", a.Node)
	q.Set("grep", a.Grep)
	limit := a.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	q.Set("limit", fmt.Sprint(limit))
	var es []event.Event
	if err := t.get(ctx, "/v1/logs", q, &es); err != nil {
		return nil, err
	}
	var lines []string
	for _, e := range es {
		lines = append(lines, e.Time.UTC().Format(time.RFC3339)+" "+e.Node+" "+e.App+": "+triage.MarkUserText(e.App, e.Facility, e.Message))
	}
	return lines, nil
}

func (t *Toolbox) peerCount(ctx context.Context, raw json.RawMessage) (any, error) {
	a := parse(raw)
	q := window(a)
	q.Set("text", a.Text)
	var counts map[string]int
	err := t.get(ctx, "/v1/peers", q, &counts)
	return counts, err
}
