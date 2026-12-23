// Package config reads Flapmon's pipeline file: one JSON document naming the
// sources, detectors, triage backends and sinks to run.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/damen-pt/flapmon/internal/activity"
	"github.com/damen-pt/flapmon/internal/export"
	"github.com/damen-pt/flapmon/internal/learn"
	"github.com/damen-pt/flapmon/internal/risk"
	"os"
	"path/filepath"
	"time"

	"github.com/damen-pt/flapmon/internal/alert"
	"github.com/damen-pt/flapmon/internal/api"
	"github.com/damen-pt/flapmon/internal/audit"
	"github.com/damen-pt/flapmon/internal/enrich"
	"github.com/damen-pt/flapmon/internal/mine"
	"github.com/damen-pt/flapmon/internal/ring"
	"github.com/damen-pt/flapmon/internal/triage"
	"github.com/damen-pt/flapmon/internal/units"
)

// DefaultPath is where the daemon and CLI look without --config.
const DefaultPath = "/etc/flapmon/flapmon.json"

type Config struct {
	StateDir  string            `json:"state_dir,omitempty"` // default /var/lib/flapmon
	Queue     int               `json:"queue,omitempty"`     // events buffered between sources and the pipeline (default 100000)
	LogLevel  string            `json:"log_level,omitempty"` // debug | info | warn | error
	Sources   []json.RawMessage `json:"sources"`
	Audit     audit.Config      `json:"audit"`
	Enrich    enrich.Config     `json:"enrich"`
	Miner     mine.Config       `json:"miner"`
	Ring      ring.Config       `json:"ring"`
	Detectors []json.RawMessage `json:"detectors"`
	Triage    triage.Config     `json:"triage"`
	Alerts    Alerts            `json:"alerts"`
	Sinks     []json.RawMessage `json:"sinks"`
	Activity  activity.Config   `json:"activity"`
	Risk      risk.Config       `json:"risk"`
	Learn     learn.Config      `json:"learn"`
	Export    export.Config     `json:"export"`
	API       *api.Config       `json:"api,omitempty"` // read-only HTTP API for flapmon mcp / ask

	// Dir is the config file's directory; relative paths resolve against it.
	Dir string `json:"-"`
}

type Alerts struct {
	DB                string         `json:"db,omitempty"`                 // default <state_dir>/alerts.db
	Coalesce          units.Duration `json:"coalesce,omitempty"`           // fold repeats for this long (default 10s)
	Retention         units.Duration `json:"retention,omitempty"`          // default 180d
	EvidenceRetention units.Duration `json:"evidence_retention,omitempty"` // default 30d
	OutboxRetention   units.Duration `json:"outbox_retention,omitempty"`   // default 7d
	// StoreFirst stores new alerts at once and adds the model's verdict when
	// it lands (default true). Off, alerts wait for their review.
	StoreFirst *bool                `json:"store_first,omitempty"`
	Incidents  alert.IncidentConfig `json:"incidents,omitempty"`
	Runbooks   []alert.Runbook      `json:"runbooks,omitempty"`
	Accuracy   Accuracy             `json:"accuracy,omitempty"`
}

// Accuracy watches the models against the admins' labels and raises a
// config alert when one starts dismissing real problems.
type Accuracy struct {
	Window    units.Duration `json:"window,omitempty"`     // labelled alerts to look at (default 14d)
	MinLabels int            `json:"min_labels,omitempty"` // per model before judging (default 20)
	MaxMissed float64        `json:"max_missed,omitempty"` // miss rate that raises an alert (default 0.1; negative: off)
}

func (a Alerts) StoreFirstOn() bool { return a.StoreFirst == nil || *a.StoreFirst }

func raw(s string) json.RawMessage { return json.RawMessage(s) }

// Default is a working configuration: Logstash over HTTP on :8514, syslog
// on UDP 514, all built-in detectors, no model, alerts to SQLite and the
// JSON sidecar.
func Default() *Config {
	c := &Config{
		Sources: []json.RawMessage{
			raw(`{"type": "http", "listen": ":8514"}`),
			raw(`{"type": "syslog", "listen": "udp://:514"}`),
		},
		Detectors: []json.RawMessage{
			raw(`{"type": "rules"}`),
			raw(`{"type": "template.new", "learn": "24h"}`),
			raw(`{"type": "template.rate"}`),
			raw(`{"type": "peer.outlier"}`),
			raw(`{"type": "slurm"}`),
			raw(`{"type": "trend"}`),
			raw(`{"type": "sequence"}`),
			raw(`{"type": "logins"}`),
		},
		Sinks: []json.RawMessage{
			raw(`{"type": "jsonl", "path": "/var/log/flapmon/alerts.jsonl"}`),
		},
	}
	c.defaults()
	return c
}

func (c *Config) defaults() {
	if c.StateDir == "" {
		c.StateDir = "/var/lib/flapmon"
	}
	if c.Queue <= 0 {
		c.Queue = 100000
	}
	if c.Alerts.DB == "" {
		c.Alerts.DB = filepath.Join(c.StateDir, "alerts.db")
	}
	if c.Alerts.Coalesce <= 0 {
		c.Alerts.Coalesce = units.Duration(10 * time.Second)
	}
	if c.Alerts.Retention <= 0 {
		c.Alerts.Retention = units.Duration(180 * 24 * time.Hour)
	}
	if c.Alerts.EvidenceRetention <= 0 {
		c.Alerts.EvidenceRetention = units.Duration(30 * 24 * time.Hour)
	}
	if c.Alerts.OutboxRetention <= 0 {
		c.Alerts.OutboxRetention = units.Duration(7 * 24 * time.Hour)
	}
	if c.Alerts.Accuracy.Window <= 0 {
		c.Alerts.Accuracy.Window = units.Duration(14 * 24 * time.Hour)
	}
	if c.Alerts.Accuracy.MinLabels <= 0 {
		c.Alerts.Accuracy.MinLabels = 20
	}
	if c.Alerts.Accuracy.MaxMissed == 0 {
		c.Alerts.Accuracy.MaxMissed = 0.1
	}
	c.Ring.Defaults()
}

// Load reads a config file. Unknown keys are errors, so typos fail loudly.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	c.Dir = filepath.Dir(abs)
	c.resolve()
	c.defaults()
	return c, nil
}

// resolve makes the config's own paths absolute relative to its file.
func (c *Config) resolve() {
	paths := []*string{&c.StateDir, &c.Alerts.DB, &c.Enrich.LabelsFile, &c.Enrich.IBTopology, &c.Triage.PromptsDir}
	for i := range c.Enrich.HostsFiles {
		paths = append(paths, &c.Enrich.HostsFiles[i])
	}
	for _, p := range paths {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(c.Dir, *p)
		}
	}
}

// Marshal renders the config, for `flapmon config show`.
func (c *Config) Marshal() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}
