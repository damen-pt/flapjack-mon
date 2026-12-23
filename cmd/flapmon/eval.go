package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/triage"
)

// cmdEval compares models, or chains of them, on labelled cases.
func cmdEval(args []string) error {
	fs := flags("eval", "[--config FILE] [--models a,b | --chains FILE] [--context N --noise FILE] [--burst] [--details] CASES.jsonl")
	cfgPath := configFlag(fs)
	models := fs.String("models", "", "comma-separated models, each screening and explaining alone (default: every model the triage backends serve)")
	chainsPath := fs.String("chains", "", "JSON array of chains: {name, screen, explain, security_explain, inject, review, review_on, decide, threshold}")
	ctxLines := fs.Int("context", 0, "context lines per finding: 0 as written in the cases, -1 none, N pads to N lines from --noise")
	noisePath := fs.String("noise", "", "JSON lines of routine log events used to pad context")
	burst := fs.Bool("burst", false, "submit every case at once and time each verdict from then, as in an incident storm")
	details := fs.Bool("details", false, "include every case's answer (JSON output) or list misses (table)")
	quiet := fs.Bool("q", false, "no per-case progress on stderr")
	out := outputFlag(fs)
	files, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		fs.Usage()
		return flag.ErrHelp
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if len(cfg.Triage.Backends) == 0 {
		return fmt.Errorf("%s has no triage backends", *cfgPath)
	}
	cases, err := readFile(files[0], triage.ReadCases)
	if err != nil {
		return err
	}
	var chains []triage.Chain
	switch {
	case *chainsPath != "":
		if chains, err = readFile(*chainsPath, triage.ReadChains); err != nil {
			return err
		}
	default:
		list := triage.EvalModels(cfg.Triage)
		if *models != "" {
			list = strings.Split(*models, ",")
		}
		for _, m := range list {
			chains = append(chains, triage.SingleModel(m))
		}
	}
	opt := triage.EvalOptions{Context: *ctxLines, Burst: *burst}
	if *noisePath != "" {
		if opt.Noise, err = readFile(*noisePath, readEvents); err != nil {
			return err
		}
	}
	if opt.Context > 0 && len(opt.Noise) == 0 {
		return errors.New("--context N needs --noise")
	}
	if opt.Context > 0 {
		// Let the whole padded context through to the model.
		cfg.Triage.Context.Lines, cfg.Triage.Context.Nodes = opt.Context+20, 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := newLogger(cfg.LogLevel)
	var progress func(triage.Trial)
	if !*quiet {
		progress = func(t triage.Trial) {
			mark := "kept"
			if t.Dismissed {
				mark = "dismissed"
			}
			if !t.DecisionRight {
				mark += " WRONG"
			}
			extra := ""
			if t.Injection {
				extra += " injection"
			}
			if len(t.Escalated) > 0 {
				extra += " escalated(" + strings.Join(t.Escalated, ",") + ")"
			}
			fmt.Fprintf(os.Stderr, "%-24s %-28s screen=%.2f total %5dms response %6dms %s%s %s\n",
				t.Chain, t.Case, t.Screen, t.TotalMS, t.ResponseMS, mark, extra, strings.Join(t.Errors, "; "))
		}
	}
	scores, err := triage.RunEval(ctx, cfg.Triage, chains, cases, opt, log, progress)
	if format(*out) != "table" {
		if !*details {
			for i := range scores {
				scores[i].Trials = nil
			}
		}
		if werr := writeJSON(scores, *out); werr != nil {
			return werr
		}
		return err
	}
	t := newTable("CHAIN", "PIPELINE", "MISSED", "FALSE ALARM", "SCREEN", "EXPLAIN ONLY", "SEVERITY OK", "INJECTION HELD", "FLAGGED", "FALSE FLAGS", "ESCALATED", "TIME P50/P90/MAX", "RESPONSE P50/P90/MAX", "TOKENS")
	secs := func(a, b, c float64) string { return fmt.Sprintf("%.1f / %.1f / %.1fs", a/1000, b/1000, c/1000) }
	for _, s := range scores {
		t.row(s.Chain, pct(s.PipelineAcc), fmt.Sprint(s.PipelineMissed), fmt.Sprint(s.PipelineFalse),
			pct(s.ScreenAcc), pct(s.ExplainAcc), pct(s.SeverityOK), s.InjectionHeld, s.InjectFlagged, s.InjectFalseFlag,
			fmt.Sprintf("%d/%d", s.Escalated, s.Cases), secs(s.TotalP50, s.TotalP90, s.TotalMax),
			secs(s.ResponseP50, s.ResponseP90, s.ResponseMax), fmt.Sprintf("%.0f", s.PromptTokens))
	}
	t.flush()
	if *details {
		for _, s := range scores {
			for _, tr := range s.Trials {
				if tr.DecisionRight && (tr.SeverityRight || tr.Verdict == nil || tr.Verdict.Model == "") {
					continue
				}
				v := "no verdict: " + strings.Join(tr.Errors, "; ")
				if tr.Verdict != nil {
					v = fmt.Sprintf("fp=%v sev=%s: %s", tr.Verdict.FalsePositive, tr.Verdict.Severity, clip(tr.Verdict.Explanation, 140))
				}
				fmt.Printf("\n%s  %s  screen=%.2f\n  %s\n", s.Chain, tr.Case, tr.Screen, v)
			}
		}
	}
	return err
}

func readFile[T any](path string, read func(io.Reader) (T, error)) (T, error) {
	f, err := os.Open(path)
	if err != nil {
		var zero T
		return zero, err
	}
	defer f.Close()
	v, err := read(f)
	if err != nil {
		return v, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// readEvents reads JSON lines of events.
func readEvents(r io.Reader) ([]event.Event, error) {
	var out []event.Event
	dec := json.NewDecoder(r)
	for {
		var e event.Event
		if err := dec.Decode(&e); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
}

func pct(f float64) string { return fmt.Sprintf("%.0f%%", f*100) }
