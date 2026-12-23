package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
)

// Tool is a function a model may call in Converse.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"` // JSON schema
	// Call runs it; the result is shown to the model as JSON data.
	Call func(ctx context.Context, args json.RawMessage) (any, error) `json:"-"`
}

// ToolDefs renders tools in the OpenAI "tools" format.
func ToolDefs(tools []Tool) json.RawMessage {
	var defs []map[string]any
	for _, t := range tools {
		defs = append(defs, map[string]any{"type": "function", "function": map[string]any{
			"name": t.Name, "description": t.Description, "parameters": t.Parameters,
		}})
	}
	b, _ := json.Marshal(defs)
	return b
}

// AssistModels are the models for questions and digests: the second
// opinion's if configured, else the explain tier's.
func (p *Pool) AssistModels() []string {
	if p.cfg.Review != nil {
		return p.cfg.Review.Models
	}
	if p.cfg.Explain != nil {
		return p.cfg.Explain.Models
	}
	return nil
}

// Converse runs a tool-calling conversation and returns the model's final
// text and the calls it made.
func (p *Pool) Converse(ctx context.Context, models []string, system, user string, tools []Tool, maxSteps, maxTokens int) (string, []string, error) {
	if len(models) == 0 {
		return "", nil, errors.New("no model configured")
	}
	msgs := []chatMessage{{Role: "system", Content: system}, {Role: "user", Content: user}}
	var calls []string
	byName := map[string]Tool{}
	for _, t := range tools {
		byName[t.Name] = t
	}
	defs := json.RawMessage(nil)
	if len(tools) > 0 {
		defs = ToolDefs(tools)
	}
	for step := 0; ; step++ {
		req := chatRequest{Messages: msgs, MaxTokens: maxTokens}
		if step < maxSteps {
			req.Tools = defs
		}
		cr, _, err := p.chat(ctx, models, req)
		if err != nil {
			return "", calls, err
		}
		m := cr.Choices[0].Message
		if len(m.ToolCalls) == 0 || step >= maxSteps {
			return m.Content, calls, nil
		}
		msgs = append(msgs, chatMessage{Role: "assistant", Content: m.Content, ToolCalls: m.ToolCalls})
		for i, tc := range m.ToolCalls {
			id := tc.ID
			if id == "" {
				id = fmt.Sprintf("call%d_%d", step, i)
				msgs[len(msgs)-1].ToolCalls[i].ID = id
			}
			calls = append(calls, tc.Function.Name+" "+clip(tc.Function.Arguments, 120))
			var out any
			t, ok := byName[tc.Function.Name]
			if !ok {
				out = "no such tool"
			} else if res, err := t.Call(ctx, json.RawMessage(tc.Function.Arguments)); err != nil {
				out = "error: " + err.Error()
			} else {
				out = res
			}
			b, _ := json.Marshal(out)
			msgs = append(msgs, chatMessage{Role: "tool", ToolCallID: id, Content: "<data>" + clip(string(b), 12000) + "</data>"})
		}
	}
}

// Generate asks for one answer, optionally constrained to a JSON schema
// (an OpenAI response_format object).
func (p *Pool) Generate(ctx context.Context, models []string, system, user string, format json.RawMessage, maxTokens int) (string, error) {
	cr, _, err := p.chat(ctx, models, chatRequest{
		Messages:       []chatMessage{{Role: "system", Content: system}, {Role: "user", Content: user}},
		MaxTokens:      maxTokens,
		Temperature:    0.9,
		ResponseFormat: format,
	})
	if err != nil {
		return "", err
	}
	return cr.Choices[0].Message.Content, nil
}

// Prompts returns the screen and explain prompts in use.
func (p *Pool) Prompts() (screen, explain string) { return p.screen, p.explain }

// DefaultPrompts are the built-in screen and explain prompts.
func DefaultPrompts() (screen, explain string) { return defaultScreenPrompt, defaultExplainPrompt }

// Attach uses managed backends that are already running (the daemon's)
// instead of starting them: each one answering /health is marked ready.
// For CLI commands that run next to the daemon.
func (p *Pool) Attach(ctx context.Context) {
	c := &http.Client{Timeout: 3 * time.Second}
	for _, b := range p.backends {
		if b.Managed == nil {
			continue
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/health", b.Managed.Port), nil)
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			b.ready.Store(true)
		}
		b.Managed.OnDemand = false // never ask a supervisor we don't run
	}
}

// Ready reports whether some backend serving one of the models is up now.
func (p *Pool) Ready(models []string) bool {
	for _, b := range p.backends {
		if b.ready.Load() && slices.ContainsFunc(models, func(m string) bool { return slices.Contains(b.Models, m) }) {
			return true
		}
	}
	return false
}

// ExplainModels are the explain tier's models.
func (p *Pool) ExplainModels() []string {
	if p.cfg.Explain == nil {
		return nil
	}
	return p.cfg.Explain.Models
}
