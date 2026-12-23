package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"syscall"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/config"
	"github.com/damen-pt/flapmon/internal/detect"
	"github.com/damen-pt/flapmon/internal/match"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/pipeline"
	"github.com/damen-pt/flapmon/internal/sink"
	"github.com/damen-pt/flapmon/internal/source"
	"github.com/damen-pt/flapmon/internal/triage"
)

func configFlag(fs *flag.FlagSet) *string {
	def := os.Getenv("FLAPMON_CONFIG")
	if def == "" {
		def = config.DefaultPath
	}
	return fs.String("config", def, "pipeline file (env FLAPMON_CONFIG)")
}

// loadConfig reads the config, or returns the defaults when the default path
// doesn't exist (so `flapmon run` works out of the box).
func loadConfig(path string) (*config.Config, error) {
	c, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) && path == config.DefaultPath {
		return config.Default(), nil
	}
	return c, err
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func cmdRun(args []string) error {
	fs := flags("run", "[--config FILE]")
	cfgPath := configFlag(fs)
	noTriage := fs.Bool("no-triage", false, "don't call any model, even if configured")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)
	slog.SetDefault(log)
	p, err := pipeline.New(cfg, log, pipeline.Options{NoTriage: *noTriage})
	if err != nil {
		return err
	}
	defer p.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			log.Info("SIGHUP: reopening sink files")
			p.Reopen()
		}
	}()
	log.Info("flapmon starting", "version", version, "state_dir", cfg.StateDir, "db", cfg.Alerts.DB,
		"triage", cfg.Triage.Enabled() && !*noTriage)
	return p.Run(ctx)
}

func cmdReplay(args []string) error {
	fs := flags("replay", "[--config FILE] [--db FILE] FILE...")
	cfgPath := configFlag(fs)
	db := fs.String("db", "", "alert database to write (default: a fresh one in a temporary directory)")
	stateDir := fs.String("state-dir", "", "state directory (default: temporary)")
	noTriage := fs.Bool("no-triage", false, "don't call any model, even if configured")
	learn := fs.String("learn", "", "override template.new's learning period (e.g. 0s to flag every new template)")
	cpuProfile := fs.String("cpuprofile", "", "write a CPU profile (go tool pprof) to this file")
	noPrefilter := fs.Bool("no-prefilter", false, "run every pattern's regex on every line, for comparing speed")
	out := outputFlag(fs)
	files, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fs.Usage()
		return flag.ErrHelp
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	tmp := ""
	if *stateDir == "" || *db == "" {
		tmp, err = os.MkdirTemp("", "flapmon-replay-")
		if err != nil {
			return err
		}
	}
	if *stateDir == "" {
		*stateDir = tmp
	}
	if *db == "" {
		*db = filepath.Join(tmp, "alerts.db")
	}
	cfg.StateDir, cfg.Alerts.DB = *stateDir, *db
	// Replay writes sidecar files next to the database, not to live paths.
	cfg.Sinks = []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"type":"jsonl","path":%q}`, filepath.Join(filepath.Dir(*db), "alerts.jsonl")))}
	if *learn != "" {
		for i, raw := range cfg.Detectors {
			var m map[string]any
			json.Unmarshal(raw, &m)
			if m["type"] == "template.new" {
				m["learn"] = *learn
				cfg.Detectors[i], _ = json.Marshal(m)
			}
		}
	}
	log := newLogger(cfg.LogLevel)
	if cfg.LogLevel == "" {
		log = newLogger("warn")
	}
	p, err := pipeline.New(cfg, log, pipeline.Options{NoTriage: *noTriage, Replay: true})
	if err != nil {
		return err
	}
	defer p.Close()
	var srcs []module.Source
	for _, f := range files {
		srcs = append(srcs, source.NewFile(f, false))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	match.Prefilter = !*noPrefilter
	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			return err
		}
		defer pprof.StopCPUProfile()
	}
	start := time.Now()
	if err := p.Replay(ctx, srcs); err != nil {
		return err
	}
	st := p.Stats()
	fmt.Fprintf(os.Stderr, "replayed %d events in %s: %d templates, %d findings, %d alerts\n",
		st.Processed, time.Since(start).Round(time.Millisecond), st.Templates, st.Alerts.Findings, st.Alerts.Created)
	fmt.Fprintf(os.Stderr, "database: %s\n", *db)
	alerts, err := p.Store().Query(ctx, alertstore.Query{Limit: 1000})
	if err != nil {
		return err
	}
	return printAlerts(alerts, *out)
}

func cmdStatus(args []string) error {
	fs := flags("status", "[--config FILE]")
	cfgPath := configFlag(fs)
	out := outputFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(cfg.StateDir, "stats.json"))
	if err != nil {
		return fmt.Errorf("no stats yet (is the daemon running? it writes %s every minute): %w", filepath.Join(cfg.StateDir, "stats.json"), err)
	}
	var st pipeline.Stats
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if format(*out) != "table" {
		return writeJSON(st, *out)
	}
	age := time.Since(st.Time).Round(time.Second)
	fmt.Printf("flapmon pid %d, up %s (stats from %s ago)\n", st.PID, st.Time.Sub(st.Started).Round(time.Second), age)
	if age > 3*time.Minute {
		fmt.Println("  warning: stats are stale; the daemon may not be running")
	}
	fmt.Printf("  events     received %d, processed %d, dropped %d, queued %d\n", st.Received, st.Processed, st.Dropped, st.Queued)
	fmt.Printf("  templates  %d\n", st.Templates)
	fmt.Printf("  ring       %d events from %d nodes, %s (%d evicted early by the size cap)\n", st.Ring.Events, st.Ring.Nodes, humanBytes(st.Ring.Bytes), st.Ring.Truncated)
	a := st.Alerts
	fmt.Printf("  findings   %d (%d folded into others, %d dropped)\n", a.Findings, a.Coalesced, a.Dropped)
	fmt.Printf("  alerts     %d created, %d updated, %d muted; %d reviewed by a model, %d triage errors\n", a.Created, a.Updated, a.Muted, a.Reviewed, a.TriageErr)
	if l := st.Learn; l != nil {
		fmt.Printf("  boots      %d seen, %d in progress, %d findings held back, %d boots reported\n", l.Boots, l.Booting, l.Held, l.Reported)
	}
	fmt.Printf("  sources    %s\n", strings.Join(st.Sources, ", "))
	fmt.Printf("  detectors  %s\n", strings.Join(st.Detectors, ", "))
	fmt.Printf("  sinks      %s\n", strings.Join(st.Sinks, ", "))
	return nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func cmdRules(args []string) error {
	fs := flags("rules", "[--config FILE]")
	cfgPath := configFlag(fs)
	out := outputFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	rules, err := detect.BuiltinRules()
	if err != nil {
		return err
	}
	if cfg, err := loadConfig(*cfgPath); err == nil {
		// Validate site rule files too, so a broken one shows up here.
		for _, raw := range cfg.Detectors {
			var head struct {
				Type string `json:"type"`
				Dir  string `json:"dir"`
			}
			json.Unmarshal(raw, &head)
			if head.Type == "rules" {
				if _, err := module.Detectors.New(raw, module.Env{ConfigDir: cfg.Dir}); err != nil {
					return err
				}
				if head.Dir != "" {
					fmt.Fprintf(os.Stderr, "site rules in %s load cleanly; listing the built-in rules\n", head.Dir)
				}
			}
		}
	}
	if format(*out) != "table" {
		return writeJSON(rules, *out)
	}
	tw := newTable("NAME", "KIND", "SEVERITY", "THRESHOLD", "DESCRIPTION")
	for _, r := range rules {
		th := "every match"
		if r.Threshold != nil {
			th = fmt.Sprintf("%d in %s", r.Threshold.Count, r.Threshold.Window)
			if len(r.Threshold.GroupBy) > 0 {
				th += " by " + strings.Join(r.Threshold.GroupBy, ",")
			}
		}
		tw.row(r.Name, string(r.Kind), r.Severity.String(), th, r.Description)
	}
	tw.flush()
	return nil
}

func cmdConfigDefault(args []string) error {
	b, err := config.Default().Marshal()
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func cmdConfigCheck(args []string) error {
	fs := flags("config check", "[--config FILE]")
	cfgPath := configFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	env := module.Env{ConfigDir: cfg.Dir, StateDir: cfg.StateDir}
	for _, raw := range cfg.Sources {
		if _, err := module.Sources.New(raw, env); err != nil {
			return err
		}
	}
	for _, raw := range cfg.Detectors {
		if _, err := module.Detectors.New(raw, env); err != nil {
			return err
		}
	}
	for _, raw := range cfg.Sinks {
		r, _, err := sink.SplitFrom(raw)
		if err != nil {
			return err
		}
		if _, err := module.Sinks.New(r, env); err != nil {
			return err
		}
	}
	if _, err := cfg.Learn.WithDefaults(); err != nil {
		return err
	}
	if cfg.Triage.Enabled() {
		if _, err := triage.New(cfg.Triage); err != nil {
			return fmt.Errorf("triage: %w", err)
		}
	}
	fmt.Printf("%s: ok (%d sources, %d detectors, %d sinks, triage %v)\n", *cfgPath, len(cfg.Sources), len(cfg.Detectors), len(cfg.Sinks), cfg.Triage.Enabled())
	return nil
}

func cmdModules(args []string) error {
	fmt.Println("sources:  ", strings.Join(module.Sources.Names(), ", "))
	fmt.Println("detectors:", strings.Join(module.Detectors.Names(), ", "))
	fmt.Println("sinks:    ", strings.Join(module.Sinks.Names(), ", "))
	fmt.Println("exporters:", strings.Join(module.Exporters.Names(), ", "))
	return nil
}
