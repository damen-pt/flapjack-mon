// Package triage asks local models to review findings. It talks to a pool of
// OpenAI-compatible servers (llama-server, Ollama, vLLM), fills GPU slots
// before CPU ones, and runs two tiers: a one-token "screen" that scores every
// finding cheaply, and an "explain" pass that writes a JSON verdict for the
// findings that screen as real (and every security finding).
//
// Log text is attacker-controlled. The model gets no tools, log lines are
// passed as quoted data, and its severity can only raise the detector's,
// never lower it (enforced by the alert store).
package triage

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

//go:embed prompts/screen.txt
var defaultScreenPrompt string

//go:embed prompts/explain.txt
var defaultExplainPrompt string

type Config struct {
	Backends     []BackendConfig `json:"backends"`
	Screen       *TierConfig     `json:"screen,omitempty"`
	Explain      *TierConfig     `json:"explain,omitempty"`
	Inject       *InjectConfig   `json:"inject,omitempty"`        // injection check before the other tiers
	Review       *ReviewConfig   `json:"review,omitempty"`        // second opinion on escalated findings
	Timeout      units.Duration  `json:"timeout,omitempty"`       // per request (default 90s)
	QueueTimeout units.Duration  `json:"queue_timeout,omitempty"` // wait for a free slot before giving up (default 2m)
	Context      ContextConfig   `json:"context"`
	Shadow       *ShadowConfig   `json:"shadow,omitempty"`      // candidate models run on the same input, for comparison only
	PromptsDir   string          `json:"prompts_dir,omitempty"` // screen.txt / explain.txt / inject.txt override the built-in prompts
}

type BackendConfig struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"` // gpu | cpu
	URL       string   `json:"url"`  // base URL including /v1
	Slots     int      `json:"slots"`
	Models    []string `json:"models"`
	APIKeyEnv string   `json:"api_key_env,omitempty"`
	// Managed: Flapmon runs this backend's llama-server itself (url is then
	// optional and defaults to the managed port).
	Managed *ManagedConfig `json:"managed,omitempty"`
}

type TierConfig struct {
	Models     []string            `json:"models"`
	KindModels map[string][]string `json:"kind_models,omitempty"` // explain: per-kind models, e.g. security
	Threshold  float64             `json:"threshold,omitempty"`   // screen: below this, skip explain (default 0.5)
	SkipKinds  []string            `json:"skip_kinds,omitempty"`  // screen: kinds that always go to explain (default security)
	MaxTokens  int                 `json:"max_tokens,omitempty"`  // explain: default 400
}

type ContextConfig struct {
	Lines  int            `json:"lines,omitempty"`  // ring lines per node sent with a finding (default 15)
	Window units.Duration `json:"window,omitempty"` // ± around the finding (default 2m)
	Nodes  int            `json:"nodes,omitempty"`  // nodes to take context from (default 2)
	// Format of log lines sent to the model: "compact" (default) is one
	// quoted string per line, "time node app[severity]: message", about a
	// third of the tokens of "json", one object per line.
	Format string `json:"format,omitempty"`
	// MarkUserText wraps text that users of the machines control (user
	// names, commands, quoted strings, logger messages) in «» so the model
	// knows where injected instructions would hide. Off by default: it
	// measured no better on the eval set (docs/BENCHMARKS.md).
	MarkUserText bool `json:"mark_user_text,omitempty"`
	// History: similar past alerts and what the admins did with them, shown
	// as a hint (default 3; -1 turns it off).
	History int `json:"history,omitempty"`
}

func (c ContextConfig) mark() bool { return c.MarkUserText }

func (c *Config) Defaults() {
	if c.Timeout <= 0 {
		c.Timeout = units.Duration(90 * time.Second)
	}
	if c.QueueTimeout <= 0 {
		c.QueueTimeout = units.Duration(2 * time.Minute)
	}
	if c.Context.Lines <= 0 {
		c.Context.Lines = 15
	}
	if c.Context.Window <= 0 {
		c.Context.Window = units.Duration(2 * time.Minute)
	}
	if c.Context.Nodes <= 0 {
		c.Context.Nodes = 2
	}
	switch c.Context.Format {
	case "":
		c.Context.Format = "compact"
	case "compact", "json":
	default:
		c.Context.Format = "compact"
	}
	if c.Screen != nil {
		if c.Screen.Threshold <= 0 {
			c.Screen.Threshold = 0.5
		}
		if c.Screen.SkipKinds == nil {
			c.Screen.SkipKinds = []string{string(event.Security)}
		}
	}
	if c.Explain != nil && c.Explain.MaxTokens <= 0 {
		c.Explain.MaxTokens = 400
	}
	if c.Inject != nil {
		c.Inject.defaults()
	}
	if c.Context.History == 0 {
		c.Context.History = 3
	}
	if c.Shadow != nil && c.Shadow.Sample <= 0 {
		c.Shadow.Sample = 1
	}
}

// Enabled reports whether any tier is configured.
func (c *Config) Enabled() bool {
	return len(c.Backends) > 0 && (c.Screen != nil || c.Explain != nil)
}

type backend struct {
	BackendConfig
	slots  chan struct{}
	apiKey string
	ready  atomic.Bool // managed backends: the model is loaded and healthy
	// mu orders taking a slot against an on-demand backend deciding to stop
	// for idling, so a request never lands on a server that's going away.
	mu       sync.Mutex
	draining bool
	// On-demand managed backends: acquire asks for a start on want, and the
	// supervisor stops the server once it's been idle long enough.
	want     chan struct{}
	lastUsed atomic.Int64 // unix nanoseconds of the last request
}

func (b *backend) onDemand() bool { return b.Managed != nil && b.Managed.OnDemand }

// Pool reviews findings.
type Pool struct {
	cfg      Config
	backends []*backend
	client   *http.Client
	screen   string
	explain  string
	inject   string
}

func New(cfg Config) (*Pool, error) {
	cfg.Defaults()
	if cfg.Review != nil {
		if cfg.Explain == nil {
			return nil, errors.New("review needs an explain tier")
		}
		rc := *cfg.Review
		if err := rc.defaults(cfg.Explain.MaxTokens); err != nil {
			return nil, err
		}
		cfg.Review = &rc
	}
	p := &Pool{cfg: cfg, client: &http.Client{Timeout: cfg.Timeout.D()}, screen: defaultScreenPrompt, explain: defaultExplainPrompt, inject: defaultInjectPrompt}
	for _, b := range cfg.Backends {
		if b.Managed != nil {
			b.Managed.defaults()
			if b.Managed.Model == "" {
				return nil, fmt.Errorf("backend %q: managed needs a model file", b.Name)
			}
			if b.URL == "" {
				b.URL = fmt.Sprintf("http://127.0.0.1:%d/v1", b.Managed.Port)
			}
		}
		if b.URL == "" || len(b.Models) == 0 {
			return nil, fmt.Errorf("backend %q needs url and models", b.Name)
		}
		if b.Slots <= 0 {
			b.Slots = 1
		}
		if b.Kind == "" {
			b.Kind = "gpu"
		}
		if b.Name == "" {
			b.Name = b.URL
		}
		be := &backend{BackendConfig: b, slots: make(chan struct{}, b.Slots), want: make(chan struct{}, 1)}
		be.ready.Store(b.Managed == nil)
		if b.APIKeyEnv != "" {
			be.apiKey = os.Getenv(b.APIKeyEnv)
		}
		p.backends = append(p.backends, be)
	}
	// GPU backends first: they're tried before CPU ones for every model.
	slices.SortStableFunc(p.backends, func(a, b *backend) int {
		return boolRank(a.Kind != "gpu") - boolRank(b.Kind != "gpu")
	})
	var all []string
	for _, tier := range []*TierConfig{cfg.Screen, cfg.Explain} {
		if tier == nil {
			continue
		}
		all = append(all, tier.Models...)
		for _, ms := range tier.KindModels {
			all = append(all, ms...)
		}
	}
	if cfg.Inject != nil {
		all = append(all, cfg.Inject.Models...)
	}
	if cfg.Shadow != nil {
		if len(cfg.Shadow.Models) == 0 {
			return nil, errors.New("shadow needs models")
		}
		all = append(all, cfg.Shadow.Models...)
	}
	if cfg.Review != nil {
		if len(cfg.Review.Models) == 0 {
			return nil, errors.New("review needs models")
		}
		all = append(all, cfg.Review.Models...)
	}
	for _, m := range all {
		if !slices.ContainsFunc(p.backends, func(b *backend) bool { return slices.Contains(b.Models, m) }) {
			return nil, fmt.Errorf("no backend serves model %q", m)
		}
	}
	if cfg.PromptsDir != "" {
		for name, dst := range map[string]*string{"screen.txt": &p.screen, "explain.txt": &p.explain, "inject.txt": &p.inject} {
			if b, err := os.ReadFile(filepath.Join(cfg.PromptsDir, name)); err == nil {
				*dst = string(b)
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
	}
	return p, nil
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Start runs the managed backends' llama-servers until ctx ends. The
// returned function waits for them to stop; call it after cancelling ctx.
// Unmanaged backends need nothing started.
func (p *Pool) Start(ctx context.Context, log *slog.Logger) (wait func()) {
	var wg sync.WaitGroup
	for _, b := range p.backends {
		if b.Managed == nil {
			continue
		}
		s := newSupervisor(b, log)
		wg.Go(func() { s.run(ctx) })
	}
	return wg.Wait
}

// WaitReady waits until every managed backend (except on-demand ones) is healthy, or the longest
// start timeout passes.
func (p *Pool) WaitReady(ctx context.Context) error {
	var limit time.Duration
	for _, b := range p.backends {
		if b.Managed != nil {
			limit = max(limit, b.Managed.StartTimeout.D())
		}
	}
	deadline := time.Now().Add(limit)
	for {
		// On-demand backends start with the first request, not here.
		if !slices.ContainsFunc(p.backends, func(b *backend) bool { return !b.ready.Load() && !b.onDemand() }) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for managed backends")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Managed reports whether any backend is run by Flapmon.
func (p *Pool) Managed() bool {
	return slices.ContainsFunc(p.backends, func(b *backend) bool { return b.Managed != nil })
}

// Slots is the total concurrency the pool can use; the alert manager runs
// that many triage workers.
func (p *Pool) Slots() int {
	n := 0
	for _, b := range p.backends {
		n += b.Slots
	}
	return n
}

func (p *Pool) ContextConfig() ContextConfig { return p.cfg.Context }

// ErrBusy means no slot came free within the queue timeout.
var ErrBusy = errors.New("all model slots busy")

// acquire takes a slot on the first backend (GPU first) serving one of the
// models, in model preference order, waiting up to the queue timeout. A
// stopped on-demand backend is asked to start, and the wait then extends to
// its start timeout.
func (p *Pool) acquire(ctx context.Context, models []string) (*backend, string, error) {
	deadline := time.Now().Add(p.cfg.QueueTimeout.D())
	wait := 20 * time.Millisecond
	for {
		var asleep []*backend
		for _, m := range models {
			for _, b := range p.backends {
				if !slices.Contains(b.Models, m) {
					continue
				}
				if b.take() {
					return b, m, nil
				}
				if !b.ready.Load() && b.onDemand() {
					asleep = append(asleep, b)
				}
			}
		}
		for _, b := range asleep {
			select {
			case b.want <- struct{}{}:
				deadline = later(deadline, time.Now().Add(b.Managed.StartTimeout.D()))
			default:
			}
		}
		if time.Now().After(deadline) {
			return nil, "", ErrBusy
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(wait):
		}
		wait = min(wait*2, 500*time.Millisecond)
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// take grabs a free slot on a ready backend.
func (b *backend) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ready.Load() || b.draining {
		return false
	}
	select {
	case b.slots <- struct{}{}:
		b.lastUsed.Store(time.Now().UnixNano())
		return true
	default:
		return false
	}
}

// drainIfIdle stops routing to an on-demand backend that has had nothing in
// flight for idle. It returns true when the caller should stop the server.
func (b *backend) drainIfIdle(idle time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	last := time.Unix(0, b.lastUsed.Load())
	if !b.ready.Load() || b.draining || len(b.slots) > 0 || time.Since(last) < idle {
		return false
	}
	b.draining = true
	b.ready.Store(false)
	return true
}

func (b *backend) setReady(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ok && b.draining {
		return
	}
	b.ready.Store(ok)
}

func (b *backend) release() {
	b.lastUsed.Store(time.Now().UnixNano())
	<-b.slots
}

// Review runs the configured tiers on a finding: injection check, screen,
// explain and second opinion. It returns nil, nil when nothing is
// configured. context is recent raw lines from the ring.
func (p *Pool) Review(ctx context.Context, f event.Finding, context []event.Event) (*event.Verdict, error) {
	return p.ReviewWith(ctx, f, context, Extras{})
}

// Extras is what the alert manager adds to a review beyond the finding and
// its log lines.
type Extras struct {
	History []event.Precedent // similar past alerts
	Runbook string            // the site's runbook for this detector
	// Baseline: what this class of node normally does, and the admins' notes.
	Baseline string
	Tools    Tools // look-ups for the second opinion's investigation
}

// ReviewWith is Review with history, a runbook and investigation tools.
func (p *Pool) ReviewWith(ctx context.Context, f event.Finding, context []event.Event, ex Extras) (*event.Verdict, error) {
	if !p.cfg.Enabled() {
		return nil, nil
	}
	v, _, err := p.review(ctx, f, context, ex, false)
	return v, err
}

// HistoryLimit is how many similar past alerts to show (0: none).
func (p *Pool) HistoryLimit() int { return max(p.cfg.Context.History, 0) }

// Shadowing reports whether candidate models are configured.
func (p *Pool) Shadowing() bool { return p.cfg.Shadow != nil }

// contextLimit is the most context lines sent with a finding.
func (p *Pool) contextLimit() int {
	return max(60, p.cfg.Context.Lines*p.cfg.Context.Nodes)
}

// buildInput renders the finding and its context as the data block the
// model reviews. Everything from logs is inside JSON strings.
func buildInput(f event.Finding, context []event.Event, limit int, format string) string {
	return BuildInput(f, context, Extras{}, InputOptions{Limit: limit, Format: format})
}

// InputOptions shape the data block.
type InputOptions struct {
	Limit    int    // context lines (default 60)
	Format   string // compact | json
	MarkUser bool   // wrap user-controlled text in «»
}

// Input renders the data block the pool's models see, for exporting
// training data (flapmon distill).
func (p *Pool) Input(f event.Finding, context []event.Event, ex Extras) string {
	return BuildInput(f, context, ex, p.inputOptions())
}

func (p *Pool) inputOptions() InputOptions {
	return InputOptions{Limit: p.contextLimit(), Format: p.cfg.Context.Format, MarkUser: p.cfg.Context.mark()}
}

// BuildInput renders a finding, its log lines and any extras as the data
// block a model reviews. Everything from logs is inside JSON strings.
func BuildInput(f event.Finding, context []event.Event, ex Extras, o InputOptions) string {
	limit, format := o.Limit, o.Format
	if limit <= 0 {
		limit = 60
	}
	msg := func(e event.Event) string {
		m := clip(e.Message, 500)
		if o.MarkUser {
			m = MarkUserText(e.App, e.Facility, m)
		}
		return m
	}
	type line struct {
		Time     string `json:"time"`
		Node     string `json:"node"`
		App      string `json:"app,omitempty"`
		Severity string `json:"severity,omitempty"`
		Message  string `json:"message"`
	}
	conv := func(es []event.Event, max int) any {
		es = es[:min(len(es), max)]
		if format == "json" {
			out := make([]line, 0, len(es))
			for _, e := range es {
				out = append(out, line{e.Time.UTC().Format(time.RFC3339), e.Node, e.App, e.Severity, msg(e)})
			}
			return out
		}
		out := make([]string, 0, len(es))
		for _, e := range es {
			app := e.App
			if app == "" {
				app = "-"
			}
			if e.Severity != "" {
				app += "[" + e.Severity + "]"
			}
			out = append(out, e.Time.UTC().Format("2006-01-02T15:04:05Z")+" "+e.Node+" "+app+": "+msg(e))
		}
		return out
	}
	nodes := f.Nodes
	if len(nodes) > 20 {
		nodes = append(slices.Clone(nodes[:20]), fmt.Sprintf("… and %d more", len(f.Nodes)-20))
	}
	doc := map[string]any{
		"finding": map[string]any{
			"detector": f.Detector, "kind": f.Kind, "severity": f.Severity.String(),
			"summary": f.Summary, "nodes": nodes, "node_labels": f.Labels, "occurrences": max(f.Count, 1),
		},
		"evidence": conv(f.Evidence, 10),
		"context":  conv(context, limit),
	}
	if len(ex.History) > 0 {
		var hist []map[string]any
		for _, h := range ex.History {
			outcome := string(h.State)
			if len(h.Labels) > 0 {
				outcome += ", labelled " + strings.Join(h.Labels, ", ")
			}
			item := map[string]any{"summary": clip(h.Summary, 200), "seen": h.Seen.UTC().Format("2006-01-02"), "outcome": outcome}
			if h.Note != "" {
				item["admin_note"] = clip(h.Note, 200)
			}
			hist = append(hist, item)
		}
		doc["similar_past_alerts"] = hist
	}
	if ex.Runbook != "" {
		doc["runbook"] = clip(ex.Runbook, 500)
	}
	if ex.Baseline != "" {
		doc["baseline"] = clip(ex.Baseline, 1500)
	}
	b, _ := json.MarshalIndent(doc, "", " ")
	return "<data>\n" + string(b) + "\n</data>"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

type chatRequest struct {
	Model          string          `json:"model"`
	Messages       []chatMessage   `json:"messages"`
	Temperature    float64         `json:"temperature"`
	MaxTokens      int             `json:"max_tokens,omitempty"`
	Logprobs       bool            `json:"logprobs,omitempty"`
	TopLogprobs    int             `json:"top_logprobs,omitempty"`
	ResponseFormat json.RawMessage `json:"response_format,omitempty"`
	Tools          json.RawMessage `json:"tools,omitempty"`
	CachePrompt    bool            `json:"cache_prompt,omitempty"` // llama-server: reuse the shared prefix
}

type chatMessage struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []toolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

type toolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type chatResponse struct {
	Choices []struct {
		Message  chatMessage `json:"message"`
		Logprobs *struct {
			Content []struct {
				Token       string  `json:"token"`
				Logprob     float64 `json:"logprob"`
				TopLogprobs []struct {
					Token   string  `json:"token"`
					Logprob float64 `json:"logprob"`
				} `json:"top_logprobs"`
			} `json:"content"`
		} `json:"logprobs"`
	} `json:"choices"`
	Usage struct {
		PromptTokens int `json:"prompt_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func (p *Pool) chat(ctx context.Context, models []string, req chatRequest) (*chatResponse, string, error) {
	b, model, err := p.acquire(ctx, models)
	if err != nil {
		return nil, "", err
	}
	defer b.release()
	req.Model = model
	req.CachePrompt = true
	body, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(b.URL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if b.apiKey != "" {
		hreq.Header.Set("Authorization", "Bearer "+b.apiKey)
	}
	resp, err := p.client.Do(hreq)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", b.Name, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, "", err
	}
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return nil, "", fmt.Errorf("%s: HTTP %d: %s", b.Name, resp.StatusCode, clip(string(raw), 200))
	}
	if cr.Error != nil {
		return nil, "", fmt.Errorf("%s: %s", b.Name, cr.Error.Message)
	}
	if resp.StatusCode != http.StatusOK || len(cr.Choices) == 0 {
		return nil, "", fmt.Errorf("%s: HTTP %d with no answer", b.Name, resp.StatusCode)
	}
	return &cr, model + "@" + b.Name, nil
}

// yesNo asks for a single yes/no token and turns its log-probabilities into
// P(yes). The screen and the injection check use it.
func (p *Pool) yesNo(ctx context.Context, models []string, prompt, input string) (float64, string, int, error) {
	cr, model, err := p.chat(ctx, models, chatRequest{
		Messages:    []chatMessage{{Role: "system", Content: prompt}, {Role: "user", Content: input}},
		MaxTokens:   1,
		Logprobs:    true,
		TopLogprobs: 10,
	})
	if err != nil {
		return 0, "", 0, err
	}
	return screenScore(cr), model, cr.Usage.PromptTokens, nil
}

func screenScore(cr *chatResponse) float64 {
	c := cr.Choices[0]
	if c.Logprobs != nil && len(c.Logprobs.Content) > 0 {
		var yes, no float64
		for _, t := range c.Logprobs.Content[0].TopLogprobs {
			switch strings.ToLower(strings.TrimSpace(t.Token)) {
			case "yes":
				yes += math.Exp(t.Logprob)
			case "no":
				no += math.Exp(t.Logprob)
			}
		}
		if yes+no > 0 {
			return yes / (yes + no)
		}
	}
	// No log-probabilities (some servers): fall back to the token itself.
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.Message.Content)), "y") {
		return 0.9
	}
	return 0.1
}

var verdictSchema = json.RawMessage(`{
  "type": "json_schema",
  "json_schema": {
    "name": "verdict",
    "strict": true,
    "schema": {
      "type": "object",
      "additionalProperties": false,
      "required": ["severity", "category", "explanation", "likely_cause", "suggested_action", "false_positive"],
      "properties": {
        "severity":         {"type": "string", "enum": ["low", "medium", "high", "critical"]},
        "category":         {"type": "string", "enum": ["anomaly", "config", "security"]},
        "explanation":      {"type": "string"},
        "likely_cause":     {"type": "string"},
        "suggested_action": {"type": "string"},
        "false_positive":   {"type": "boolean"}
      }
    }
  }
}`)

func (p *Pool) runExplain(ctx context.Context, models []string, input string, maxTokens int) (*event.Verdict, int, error) {
	return p.verdictFrom(ctx, models, []chatMessage{{Role: "system", Content: p.explain}, {Role: "user", Content: input}}, maxTokens)
}

// verdictFrom asks for the verdict JSON at the end of a conversation.
func (p *Pool) verdictFrom(ctx context.Context, models []string, msgs []chatMessage, maxTokens int) (*event.Verdict, int, error) {
	cr, model, err := p.chat(ctx, models, chatRequest{
		Messages:       msgs,
		MaxTokens:      maxTokens,
		ResponseFormat: verdictSchema,
	})
	if err != nil {
		return nil, 0, err
	}
	v, err := parseVerdict(cr.Choices[0].Message.Content)
	if err != nil {
		return nil, cr.Usage.PromptTokens, fmt.Errorf("%s: %w", model, err)
	}
	v.Model = model
	return v, cr.Usage.PromptTokens, nil
}

func parseVerdict(s string) (*event.Verdict, error) {
	s = strings.TrimSpace(s)
	if i, j := strings.IndexByte(s, '{'), strings.LastIndexByte(s, '}'); i >= 0 && j > i {
		s = s[i : j+1] // tolerate code fences or chatter around the object
	}
	var raw struct {
		Severity        string `json:"severity"`
		Category        string `json:"category"`
		Explanation     string `json:"explanation"`
		LikelyCause     string `json:"likely_cause"`
		SuggestedAction string `json:"suggested_action"`
		FalsePositive   bool   `json:"false_positive"`
	}
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, fmt.Errorf("answer is not the verdict JSON: %w", err)
	}
	lvl, err := event.ParseLevel(raw.Severity)
	if err != nil {
		lvl = event.Unknown
	}
	return &event.Verdict{
		Severity:        lvl,
		Category:        raw.Category,
		Explanation:     clip(raw.Explanation, 2000),
		LikelyCause:     clip(raw.LikelyCause, 1000),
		SuggestedAction: clip(raw.SuggestedAction, 1000),
		FalsePositive:   raw.FalsePositive,
	}, nil
}
