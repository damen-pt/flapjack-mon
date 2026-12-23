package triage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/damen-pt/flapmon/internal/units"
)

// ManagedConfig makes Flapmon run the backend's llama-server itself instead
// of using one someone else runs. Flapmon starts it, waits for the model to
// load, routes requests to it only while it is healthy, restarts it with
// backoff when it dies, and stops it on shutdown.
type ManagedConfig struct {
	Command      string         `json:"command,omitempty"`       // default "llama-server" (looked up in PATH)
	Model        string         `json:"model"`                   // path to a .gguf file
	Port         int            `json:"port,omitempty"`          // default 8090; bound to 127.0.0.1
	CtxPerSlot   int            `json:"ctx_per_slot,omitempty"`  // tokens per slot (default 8192); -c is this × slots
	GPULayers    *int           `json:"gpu_layers,omitempty"`    // -ngl (default 999: everything on the GPU; 0 for CPU)
	Threads      int            `json:"threads,omitempty"`       // -t (default: llama-server's choice)
	Args         []string       `json:"args,omitempty"`          // extra llama-server arguments
	Env          []string       `json:"env,omitempty"`           // extra KEY=VALUE for the process
	StartTimeout units.Duration `json:"start_timeout,omitempty"` // model load (default 5m)
	LogLevel     string         `json:"log_level,omitempty"`     // level for llama-server output in Flapmon's log (default debug)
	// OnDemand: start llama-server with the first request instead of at
	// start-up, and stop it after IdleStop without requests. For big models
	// that only see escalations, so they don't hold memory all day.
	OnDemand bool           `json:"on_demand,omitempty"`
	IdleStop units.Duration `json:"idle_stop,omitempty"` // default 10m
}

func (m *ManagedConfig) defaults() {
	if m.Command == "" {
		m.Command = "llama-server"
	}
	if m.Port == 0 {
		m.Port = 8090
	}
	if m.CtxPerSlot <= 0 {
		m.CtxPerSlot = 8192
	}
	if m.GPULayers == nil {
		n := 999
		m.GPULayers = &n
	}
	if m.StartTimeout <= 0 {
		m.StartTimeout = units.Duration(5 * time.Minute)
	}
	if m.IdleStop <= 0 {
		m.IdleStop = units.Duration(10 * time.Minute)
	}
}

// args builds the llama-server command line. The first model name is the
// alias requests use; the user's args come last so they can override.
func (m *ManagedConfig) args(b BackendConfig) []string {
	a := []string{
		"--model", m.Model,
		"--alias", b.Models[0],
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(m.Port),
		"--parallel", strconv.Itoa(b.Slots),
		"--ctx-size", strconv.Itoa(m.CtxPerSlot * b.Slots),
		"--n-gpu-layers", strconv.Itoa(*m.GPULayers),
		"--jinja",
	}
	if m.Threads > 0 {
		a = append(a, "--threads", strconv.Itoa(m.Threads))
	}
	return append(a, m.Args...)
}

// supervisor runs one managed llama-server.
type supervisor struct {
	name   string
	cfg    ManagedConfig
	argv   []string
	health string
	log    *slog.Logger
	level  slog.Level
	ready  *atomic.Bool
	client *http.Client
	b      *backend

	mu   sync.Mutex
	tail []string // last lines of output, logged when the process dies
}

const (
	healthEvery = 10 * time.Second
	maxBackoff  = time.Minute
	tailLines   = 20
)

func newSupervisor(b *backend, log *slog.Logger) *supervisor {
	m := *b.Managed
	var level slog.Level
	if err := level.UnmarshalText([]byte(strings.ToUpper(m.LogLevel))); err != nil || m.LogLevel == "" {
		level = slog.LevelDebug
	}
	return &supervisor{
		name: b.Name, cfg: m, argv: m.args(b.BackendConfig),
		health: fmt.Sprintf("http://127.0.0.1:%d/health", m.Port),
		log:    log.With("backend", b.Name), level: level, ready: &b.ready,
		client: &http.Client{Timeout: 5 * time.Second}, b: b,
	}
}

// errIdle stops an on-demand server that has had no requests for a while.
var errIdle = errors.New("idle")

// run keeps llama-server running until ctx ends. An on-demand server waits
// for a request first, and goes back to waiting when it's stopped for idling.
func (s *supervisor) run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		if s.cfg.OnDemand {
			select {
			case <-ctx.Done():
				return
			case <-s.b.want:
			}
		}
		started := time.Now()
		s.b.mu.Lock()
		s.b.draining = false
		s.b.mu.Unlock()
		err := s.once(ctx)
		s.b.setReady(false)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errIdle) {
			s.log.Info("llama-server stopped after idling", "idle", s.cfg.IdleStop.D())
			backoff = time.Second
			continue
		}
		if time.Since(started) > 5*time.Minute {
			backoff = time.Second
		}
		s.mu.Lock()
		tail := strings.Join(s.tail, "\n")
		s.mu.Unlock()
		s.log.Error("llama-server stopped; restarting", "err", err, "in", backoff, "output", tail)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// once starts the process and returns when it exits or ctx ends.
func (s *supervisor) once(ctx context.Context) error {
	if _, err := os.Stat(s.cfg.Model); err != nil {
		return fmt.Errorf("model: %w", err)
	}
	cmd := exec.Command(s.cfg.Command, s.argv...)
	cmd.Env = append(os.Environ(), s.cfg.Env...)
	// Its own process group, so a terminal ^C reaches Flapmon first and
	// Flapmon stops it in order.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	w := &lineWriter{emit: s.line}
	cmd.Stdout, cmd.Stderr = w, w
	cmd.WaitDelay = 5 * time.Second // don't hang on a grandchild holding the pipe
	if err := cmd.Start(); err != nil {
		return err
	}
	s.log.Info("llama-server starting", "pid", cmd.Process.Pid, "model", s.cfg.Model, "cmd", s.cfg.Command+" "+strings.Join(s.argv, " "))

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go s.watch(runCtx, cmd.Process.Pid)
	idle := make(chan struct{})
	if s.cfg.OnDemand {
		s.b.lastUsed.Store(time.Now().UnixNano())
		go s.idle(runCtx, idle)
	}

	shutdown := func() {
		stop() // no more health checks marking it ready
		s.b.setReady(false)
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
	}
	select {
	case err := <-exited:
		return fmt.Errorf("exited: %w", err)
	case <-idle:
		shutdown()
		return errIdle
	case <-ctx.Done():
		shutdown()
		s.log.Info("llama-server stopped")
		return ctx.Err()
	}
}

// idle closes stop once the server has had no request in flight and none
// started for IdleStop.
func (s *supervisor) idle(ctx context.Context, stop chan struct{}) {
	every := min(s.cfg.IdleStop.D()/4, 5*time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		if s.b.drainIfIdle(s.cfg.IdleStop.D()) {
			close(stop)
			return
		}
	}
}

// watch marks the backend ready once /health answers 200 and keeps checking.
// A server that stops answering for a minute is killed and restarted.
func (s *supervisor) watch(ctx context.Context, pid int) {
	started := time.Now()
	loadBy := started.Add(s.cfg.StartTimeout.D())
	every := 500 * time.Millisecond
	var lastOK time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		ok := s.healthy(ctx)
		switch {
		case ok && !s.ready.Load():
			s.log.Info("llama-server ready", "took", time.Since(started).Round(time.Millisecond))
			s.b.setReady(true)
			every = healthEvery
		case !ok && s.ready.Load():
			s.log.Warn("llama-server health check failed")
			s.b.setReady(false)
		}
		if ok {
			lastOK = time.Now()
			continue
		}
		stuck := lastOK.IsZero() && time.Now().After(loadBy) || !lastOK.IsZero() && time.Since(lastOK) > time.Minute
		if stuck {
			s.log.Error("llama-server unresponsive; killing it")
			syscall.Kill(pid, syscall.SIGKILL)
			return
		}
	}
}

func (s *supervisor) healthy(ctx context.Context) bool {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.health, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (s *supervisor) line(line string) {
	s.mu.Lock()
	s.tail = append(s.tail, line)
	if len(s.tail) > tailLines {
		s.tail = s.tail[len(s.tail)-tailLines:]
	}
	s.mu.Unlock()
	s.log.Log(context.Background(), s.level, "llama-server", "line", line)
}

// lineWriter splits a process's output into lines.
type lineWriter struct {
	mu   sync.Mutex
	buf  []byte
	emit func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		if line := strings.TrimRight(string(w.buf[:i]), "\r"); line != "" {
			w.emit(line)
		}
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > 64<<10 { // a runaway line without a newline
		w.emit(string(w.buf))
		w.buf = w.buf[:0]
	}
	return len(p), nil
}
