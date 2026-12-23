package detect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/damen-pt/flapmon/internal/match"
	"io"
	"log/slog"
	"os/exec"
	"slices"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
)

// execDetector runs an external program as a detector: events go to its
// stdin as JSON lines, findings come back on its stdout as JSON lines. Write
// one in any language. It's restarted if it exits; if it can't keep up,
// events are dropped rather than slowing the pipeline.
type execDetector struct {
	Cmd   []string `json:"cmd"`
	Apps  []string `json:"apps"`  // only send events from these apps (default all)
	Match string   `json:"match"` // only send events whose message matches
	Queue int      `json:"queue"` // events buffered for the program (default 10000)
	Label string   `json:"name"`  // detector name in findings (default exec:<program>)

	match *match.Pattern
	ch    chan event.Event
	log   *slog.Logger
}

func newExec(raw json.RawMessage, env module.Env) (module.Detector, error) {
	d := &execDetector{Queue: 10000}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	if len(d.Cmd) == 0 {
		return nil, fmt.Errorf("cmd is required")
	}
	if d.Match != "" {
		re, err := match.Compile(d.Match)
		if err != nil {
			return nil, fmt.Errorf("match: %w", err)
		}
		d.match = re
	}
	if d.Label == "" {
		d.Label = "exec:" + d.Cmd[0]
	}
	d.ch = make(chan event.Event, d.Queue)
	d.log = env.Log
	if d.log == nil {
		d.log = slog.Default()
	}
	return d, nil
}

func (d *execDetector) Name() string { return d.Label }

func (d *execDetector) Observe(e *event.Event, _ func(event.Finding)) {
	if len(d.Apps) > 0 && !slices.Contains(d.Apps, e.App) {
		return
	}
	if d.match != nil && !d.match.MatchString(e.Message) {
		return
	}
	select {
	case d.ch <- *e:
	default:
	}
}

func (d *execDetector) Start(ctx context.Context, emit func(event.Finding)) {
	go func() {
		backoff := time.Second
		for ctx.Err() == nil {
			start := time.Now()
			err := d.run(ctx, emit)
			if ctx.Err() != nil {
				return
			}
			d.log.Warn("exec detector exited; restarting", "detector", d.Label, "err", err, "in", backoff)
			if time.Since(start) > time.Minute {
				backoff = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
		}
	}()
}

func (d *execDetector) run(ctx context.Context, emit func(event.Finding)) error {
	cmd := exec.CommandContext(ctx, d.Cmd[0], d.Cmd[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.read(stdout, emit)
	}()
	w := bufio.NewWriter(stdin)
	enc := json.NewEncoder(w)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-done:
			break loop
		case e := <-d.ch:
			if err := enc.Encode(e); err != nil {
				break loop
			}
		case <-tick.C:
			if w.Flush() != nil {
				break loop
			}
		}
	}
	stdin.Close()
	<-done
	return cmd.Wait()
}

func (d *execDetector) read(r io.Reader, emit func(event.Finding)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var f event.Finding
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			d.log.Warn("exec detector wrote a line that isn't a finding", "detector", d.Label, "err", err)
			continue
		}
		if f.Detector == "" {
			f.Detector = d.Label
		}
		if f.Kind == "" {
			f.Kind = event.Anomaly
		}
		if f.Severity == event.Unknown {
			f.Severity = event.Medium
		}
		if f.Fingerprint == "" {
			f.Fingerprint = f.Detector + "|" + f.Summary
		}
		if f.Time.IsZero() {
			f.Time = time.Now()
		}
		emit(f)
	}
}
