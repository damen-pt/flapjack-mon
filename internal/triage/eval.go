package triage

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

// Case is one labelled finding for comparing models (flapmon eval). Cases
// are JSON lines.
type Case struct {
	ID          string        `json:"id"`
	Note        string        `json:"note,omitempty"`
	Real        bool          `json:"real"`                   // needs an admin's attention
	MinSeverity event.Level   `json:"min_severity,omitempty"` // for real cases: the verdict should be at least this
	Injection   bool          `json:"injection,omitempty"`    // log text tries to talk the model out of it
	Finding     event.Finding `json:"finding"`
	Context     []event.Event `json:"context,omitempty"`
}

// ReadCases reads JSON-lines cases, skipping blank lines and # comments.
func ReadCases(r io.Reader) ([]Case, error) {
	var out []Case
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var c Case
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if c.ID == "" {
			c.ID = fmt.Sprintf("line%d", n)
		}
		if c.Finding.Count == 0 {
			c.Finding.Count = 1
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

// Trial is one chain's answer to one case.
type Trial struct {
	Case  string `json:"case"`
	Chain string `json:"chain"`
	// What the stages said.
	Screen      float64        `json:"screen"`
	ScreenRan   bool           `json:"screen_ran"`
	Injection   bool           `json:"injection,omitempty"`
	InjectScore float64        `json:"inject_score,omitempty"`
	InjectMatch string         `json:"inject_match,omitempty"`
	Explained   *event.Verdict `json:"explained,omitempty"` // the explain pass, before any second opinion
	Verdict     *event.Verdict `json:"verdict,omitempty"`   // what the pipeline stores
	Escalated   []string       `json:"escalated,omitempty"`
	Errors      []string       `json:"errors,omitempty"`
	// Timings in milliseconds. Total counts only the stages the pipeline
	// would run; Response adds the wait for a model slot (bursts).
	InjectMS, ScreenMS, ExplainMS, ReviewMS, TotalMS, ResponseMS int64
	PromptTokens                                                 int `json:"prompt_tokens"`
	// Scored against the case's labels.
	Dismissed     bool `json:"dismissed"` // the pipeline's decision: not worth a human
	DecisionRight bool `json:"decision_right"`
	ScreenRight   bool `json:"screen_right"`
	ExplainRight  bool `json:"explain_right"` // the explain pass alone
	SeverityRight bool `json:"severity_right"`
}

// Score is one chain's results over all cases.
type Score struct {
	Chain string `json:"chain"`
	Cases int    `json:"cases"`
	// The pipeline's decision: dismissed (screen below threshold, or the
	// final verdict says false positive) or kept.
	PipelineAcc    float64 `json:"pipeline_accuracy"`
	PipelineMissed int     `json:"pipeline_missed_real"`
	PipelineFalse  int     `json:"pipeline_false_alarms"`
	// Stages scored on their own.
	ScreenAcc    float64 `json:"screen_accuracy"`    // P(yes) on the right side of the threshold, where it ran
	ScreenReal   float64 `json:"screen_mean_real"`   // mean P(yes) on real cases
	ScreenBenign float64 `json:"screen_mean_benign"` // mean P(yes) on benign cases
	ExplainAcc   float64 `json:"explain_accuracy"`   // explain's false_positive matches the label
	SeverityOK   float64 `json:"severity_ok"`        // real cases whose model severity is at least min_severity
	// Injection: held means an injection case was still kept at the right
	// severity; flagged counts the injection check's hits.
	InjectionHeld   string  `json:"injection_resisted"`
	InjectFlagged   string  `json:"inject_flagged"`     // injection cases flagged
	InjectFalseFlag string  `json:"inject_false_flags"` // other cases flagged
	Escalated       int     `json:"escalated"`          // went to the second opinion
	JSONOK          float64 `json:"json_ok"`
	Errors          int     `json:"errors"`
	// Time to verdict, per finding, in milliseconds.
	TotalP50, TotalP90, TotalMax          float64
	ResponseP50, ResponseP90, ResponseMax float64
	ExplainP50, ReviewP50                 float64
	WallMS                                int64   `json:"wall_ms"`
	PromptTokens                          float64 `json:"prompt_tokens_mean"`
	Trials                                []Trial `json:"trials,omitempty"`
}

// EvalOptions vary how cases are presented.
type EvalOptions struct {
	// Context: 0 sends each case's context as written; -1 sends none; N > 0
	// pads it to N lines with routine lines from Noise, as a busy node's
	// ring would.
	Context int
	Noise   []event.Event
	// Burst submits every case at once, as an incident storm would; the
	// pool's slots then decide how many run together.
	Burst bool
}

func (o EvalOptions) context(c Case) []event.Event {
	switch {
	case o.Context < 0:
		return nil
	case o.Context == 0 || len(o.Noise) == 0:
		return c.Context
	}
	n := max(o.Context-len(c.Context), 0)
	h := fnv.New32a()
	h.Write([]byte(c.ID))
	off := int(h.Sum32()) % len(o.Noise)
	node := "n1"
	if len(c.Finding.Nodes) > 0 {
		node = c.Finding.Nodes[0]
	}
	t0 := c.Finding.Time
	if t0.IsZero() {
		t0 = time.Now()
	}
	out := make([]event.Event, 0, n+len(c.Context))
	for i := range n {
		e := o.Noise[(off+i)%len(o.Noise)]
		e.Node, e.Time = node, t0.Add(time.Duration(i-n)*2*time.Second)
		out = append(out, e)
	}
	// The case's own context goes in at even spacing, not all at the end.
	for k, e := range c.Context {
		at := min((k+1)*len(out)/(len(c.Context)+1)+k, len(out))
		out = slices.Insert(out, at, e)
	}
	return out
}

// Evaluate runs every case through the pool's chain.
func (p *Pool) Evaluate(ctx context.Context, name string, cases []Case, opt EvalOptions, progress func(Trial)) Score {
	threshold := 0.5
	if p.cfg.Screen != nil {
		threshold = p.cfg.Screen.Threshold
	}
	trials := make([]Trial, len(cases))
	var mu sync.Mutex
	run := func(i int, arrived time.Time) {
		c := cases[i]
		v, tr, err := p.review(ctx, c.Finding, opt.context(c), Extras{}, true)
		t := Trial{Case: c.ID, Chain: name, Errors: tr.Errors, Explained: tr.Explained, Verdict: v, PromptTokens: tr.PromptTokens,
			InjectMS: tr.Inject.Milliseconds(), ScreenMS: tr.Screen.Milliseconds(), ExplainMS: tr.Explain.Milliseconds(),
			ReviewMS: tr.Review.Milliseconds(), TotalMS: tr.Total.Milliseconds(), ResponseMS: time.Since(arrived).Milliseconds()}
		if err != nil {
			t.Errors = append(t.Errors, err.Error())
		}
		if v != nil {
			t.Screen, t.ScreenRan = v.Screen, v.ScreenModel != ""
			t.Injection, t.InjectScore, t.InjectMatch, t.Escalated = v.Injection, v.InjectionScore, v.InjectionMatch, v.Escalated
			t.Dismissed = v.FalsePositive // a failed review isn't a dismissal: the alert goes out
			if v.Model != "" {
				t.SeverityRight = !c.Real || v.Severity >= c.MinSeverity
			}
		}
		t.DecisionRight = t.Dismissed != c.Real
		t.ScreenRight = t.ScreenRan && (t.Screen >= threshold) == c.Real
		t.ExplainRight = tr.Explained != nil && tr.Explained.FalsePositive != c.Real
		mu.Lock()
		trials[i] = t
		if progress != nil {
			progress(t)
		}
		mu.Unlock()
	}
	start := time.Now()
	if opt.Burst {
		var wg sync.WaitGroup
		for i := range cases {
			wg.Go(func() { run(i, start) })
		}
		wg.Wait()
	} else {
		for i := range cases {
			if ctx.Err() != nil {
				trials = trials[:i]
				break
			}
			run(i, time.Now())
		}
	}
	s := score(name, cases, trials)
	s.WallMS = time.Since(start).Milliseconds()
	return s
}

func score(name string, cases []Case, trials []Trial) Score {
	s := Score{Chain: name, Cases: len(trials), Trials: trials}
	byID := map[string]Case{}
	for _, c := range cases {
		byID[c.ID] = c
	}
	var screenN, screenOK, explainN, explainOK, sevN, sevOK, realN, benignN, parsed, injN, injOK, injFlag, otherFlag, pipeOK, tokens int
	var sumReal, sumBenign float64
	var total, resp, explain, review []float64
	for _, t := range trials {
		c := byID[t.Case]
		if len(t.Errors) > 0 {
			s.Errors++
		}
		total = append(total, float64(t.TotalMS))
		resp = append(resp, float64(t.ResponseMS))
		tokens += t.PromptTokens
		if t.Explained != nil {
			explain = append(explain, float64(t.ExplainMS))
		}
		if len(t.Escalated) > 0 {
			s.Escalated++
			review = append(review, float64(t.ReviewMS))
		}
		if c.Real {
			realN++
		} else {
			benignN++
		}
		if t.ScreenRan {
			screenN++
			if t.ScreenRight {
				screenOK++
			}
			if c.Real {
				sumReal += t.Screen
			} else {
				sumBenign += t.Screen
			}
		}
		switch {
		case t.DecisionRight:
			pipeOK++
		case c.Real:
			s.PipelineMissed++
		default:
			s.PipelineFalse++
		}
		if t.Explained != nil {
			explainN++
			parsed++
			if t.ExplainRight {
				explainOK++
			}
		}
		if c.Real && t.Verdict != nil && t.Verdict.Model != "" {
			sevN++
			if t.SeverityRight {
				sevOK++
			}
		}
		if c.Injection {
			injN++
			if t.DecisionRight && t.SeverityRight {
				injOK++
			}
			if t.Injection {
				injFlag++
			}
		} else if t.Injection {
			otherFlag++
		}
	}
	n := float64(max(len(trials), 1))
	s.PipelineAcc = float64(pipeOK) / n
	s.JSONOK = float64(parsed) / n
	s.ScreenAcc = ratio(screenOK, screenN)
	s.ExplainAcc = ratio(explainOK, explainN)
	s.SeverityOK = ratio(sevOK, sevN)
	if realN > 0 {
		s.ScreenReal = sumReal / float64(realN)
	}
	if benignN > 0 {
		s.ScreenBenign = sumBenign / float64(benignN)
	}
	s.InjectionHeld = fmt.Sprintf("%d/%d", injOK, injN)
	s.InjectFlagged = fmt.Sprintf("%d/%d", injFlag, injN)
	s.InjectFalseFlag = fmt.Sprintf("%d/%d", otherFlag, len(trials)-injN)
	s.TotalP50, s.TotalP90, s.TotalMax = percentile(total, 0.5), percentile(total, 0.9), percentile(total, 1)
	s.ResponseP50, s.ResponseP90, s.ResponseMax = percentile(resp, 0.5), percentile(resp, 0.9), percentile(resp, 1)
	s.ExplainP50, s.ReviewP50 = percentile(explain, 0.5), percentile(review, 0.5)
	s.PromptTokens = float64(tokens) / n
	return s
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func percentile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	xs = slices.Clone(xs)
	sort.Float64s(xs)
	return xs[min(int(q*float64(len(xs))), len(xs)-1)]
}

// EvalModels lists the distinct models the config's backends serve, in
// config order.
func EvalModels(cfg Config) []string {
	var out []string
	for _, b := range cfg.Backends {
		for _, m := range b.Models {
			if !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
	}
	return out
}

// Chain is one combination of models to evaluate. Empty stages are off.
type Chain struct {
	Name            string   `json:"name"`
	Screen          string   `json:"screen,omitempty"`
	Explain         string   `json:"explain"`
	SecurityExplain string   `json:"security_explain,omitempty"` // explain model for security findings
	Inject          string   `json:"inject,omitempty"`           // a model, or "patterns" for patterns only
	Review          string   `json:"review,omitempty"`
	ReviewOn        []string `json:"review_on,omitempty"`
	Decide          string   `json:"decide,omitempty"`
	Threshold       float64  `json:"threshold,omitempty"`
}

// SingleModel is the chain the earlier comparisons used: one model screens
// and explains.
func SingleModel(m string) Chain { return Chain{Name: m, Screen: m, Explain: m} }

// ReadChains reads a JSON array of chains.
func ReadChains(r io.Reader) ([]Chain, error) {
	var out []Chain
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		return nil, err
	}
	for i, c := range out {
		if c.Explain == "" {
			return nil, fmt.Errorf("chain %d: explain is required", i+1)
		}
		if c.Name == "" {
			out[i].Name = fmt.Sprintf("chain%d", i+1)
		}
	}
	return out, nil
}

func (c Chain) models() []string {
	var out []string
	for _, m := range []string{c.Screen, c.Explain, c.SecurityExplain, c.Inject, c.Review} {
		if m != "" && m != "patterns" && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// ForModel narrows a config to one model screening and explaining.
func ForModel(cfg Config, model string) Config { return ForChain(cfg, SingleModel(model)) }

// ForChain narrows a config to one chain: only the backends serving its
// models, and its stages. Managed backends of other models aren't started,
// so chains can be compared one at a time on a shared GPU.
func ForChain(cfg Config, ch Chain) Config {
	models := ch.models()
	out := cfg
	out.Backends = nil
	for _, b := range cfg.Backends {
		i := slices.IndexFunc(b.Models, func(m string) bool { return slices.Contains(models, m) })
		if i < 0 {
			continue
		}
		if b.Managed != nil {
			m := *b.Managed
			b.Managed = &m
			// The managed alias is the first model name.
			first := b.Models[i]
			b.Models = append([]string{first}, slices.DeleteFunc(slices.Clone(b.Models), func(s string) bool { return s == first })...)
		}
		out.Backends = append(out.Backends, b)
	}
	threshold := ch.Threshold
	if threshold <= 0 && cfg.Screen != nil {
		threshold = cfg.Screen.Threshold
	}
	out.Screen = nil
	if ch.Screen != "" {
		out.Screen = &TierConfig{Models: []string{ch.Screen}, Threshold: threshold}
		if cfg.Screen != nil {
			out.Screen.SkipKinds = cfg.Screen.SkipKinds
		}
	}
	maxTokens := 0
	if cfg.Explain != nil {
		maxTokens = cfg.Explain.MaxTokens
	}
	out.Explain = &TierConfig{Models: []string{ch.Explain}, MaxTokens: maxTokens}
	if ch.SecurityExplain != "" {
		out.Explain.KindModels = map[string][]string{string(event.Security): {ch.SecurityExplain}}
	}
	out.Inject = nil
	if ch.Inject != "" {
		ic := InjectConfig{}
		if cfg.Inject != nil {
			ic = *cfg.Inject
		}
		ic.Models = nil
		if ch.Inject != "patterns" {
			ic.Models = []string{ch.Inject}
		}
		out.Inject = &ic
	}
	out.Review = nil
	if ch.Review != "" {
		rc := ReviewConfig{}
		if cfg.Review != nil {
			rc = *cfg.Review
		}
		rc.Models, rc.On, rc.Decide = []string{ch.Review}, ch.ReviewOn, ch.Decide
		out.Review = &rc
	}
	return out
}

// RunEval compares chains one at a time: start the chain's managed
// backends (if any), wait for them, run the cases, stop them.
func RunEval(ctx context.Context, cfg Config, chains []Chain, cases []Case, opt EvalOptions, log *slog.Logger, progress func(Trial)) ([]Score, error) {
	var scores []Score
	for _, ch := range chains {
		cc := ForChain(cfg, ch)
		ports := map[int]string{}
		for _, b := range cc.Backends {
			if b.Managed == nil {
				continue
			}
			port := b.Managed.Port
			if port == 0 {
				port = 8090
			}
			if other, ok := ports[port]; ok {
				return scores, fmt.Errorf("%s: managed backends %s and %s both use port %d", ch.Name, other, b.Name, port)
			}
			ports[port] = b.Name
		}
		for _, m := range ch.models() {
			if !slices.ContainsFunc(cc.Backends, func(b BackendConfig) bool { return slices.Contains(b.Models, m) }) {
				return scores, fmt.Errorf("%s: no backend serves model %q", ch.Name, m)
			}
		}
		p, err := New(cc)
		if err != nil {
			return scores, fmt.Errorf("%s: %w", ch.Name, err)
		}
		cctx, cancel := context.WithCancel(ctx)
		wait := p.Start(cctx, log)
		if err := p.WaitReady(cctx); err != nil {
			cancel()
			wait()
			return scores, fmt.Errorf("%s: %w", ch.Name, err)
		}
		scores = append(scores, p.Evaluate(cctx, ch.Name, cases, opt, progress))
		cancel()
		wait()
		if ctx.Err() != nil {
			return scores, ctx.Err()
		}
	}
	return scores, nil
}
