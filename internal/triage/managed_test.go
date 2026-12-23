package triage

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

// The test binary doubles as a fake llama-server when FLAPMON_FAKE_LLAMA is
// set: /health answers 503 while "loading", then 200; /die exits.
func TestMain(m *testing.M) {
	if os.Getenv("FLAPMON_FAKE_LLAMA") == "1" {
		fakeLlamaServer()
		return
	}
	os.Exit(m.Run())
}

func fakeLlamaServer() {
	args := os.Args[1:]
	arg := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	if _, err := os.Stat(arg("--model")); err != nil || arg("--alias") == "" {
		os.Stderr.WriteString("bad args: " + strings.Join(args, " ") + "\n")
		os.Exit(2)
	}
	loaded := time.Now().Add(300 * time.Millisecond)
	llm := &fakeLLM{yes: 0.9, answer: verdict}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if time.Now().Before(loaded) {
			http.Error(w, `{"error":"Loading model"}`, http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/die", func(w http.ResponseWriter, r *http.Request) { os.Exit(3) })
	mux.Handle("/v1/", llm)
	os.Stdout.WriteString("main: model loaded\n")
	http.ListenAndServe(arg("--host")+":"+arg("--port"), mux)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestManagedBackend(t *testing.T) {
	model := filepath.Join(t.TempDir(), "m.gguf")
	os.WriteFile(model, []byte("gguf"), 0o644)
	port := freePort(t)
	var lines atomic.Int32
	log := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) {
		if strings.Contains(string(p), "model loaded") {
			lines.Add(1)
		}
	}), &slog.HandlerOptions{Level: slog.LevelDebug}))

	p, err := New(Config{
		Backends: []BackendConfig{{Name: "own", Slots: 2, Models: []string{"small"}, Managed: &ManagedConfig{
			Command: os.Args[0], Model: model, Port: port, Env: []string{"FLAPMON_FAKE_LLAMA=1"},
			StartTimeout: units.Duration(10 * time.Second),
		}}},
		Screen: &TierConfig{Models: []string{"small"}}, Explain: &TierConfig{Models: []string{"small"}},
		QueueTimeout: units.Duration(100 * time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.backends[0].URL; got != "http://127.0.0.1:"+itoa(port)+"/v1" {
		t.Errorf("default url %s", got)
	}
	// Before Start nothing is ready: reviews fail fast instead of hanging.
	if _, err := p.Review(context.Background(), finding(event.Anomaly), nil); err == nil {
		t.Error("review before the model loaded succeeded")
	}

	ctx, cancel := context.WithCancel(context.Background())
	wait := p.Start(ctx, log)
	if err := p.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	v, err := p.Review(ctx, finding(event.Anomaly), nil)
	if err != nil || v.Explanation != "GPU fell off the bus" {
		t.Fatalf("review: %+v %v", v, err)
	}

	// It dies; the supervisor notices, restarts it, and it serves again.
	http.Get("http://127.0.0.1:" + itoa(port) + "/die")
	deadline := time.Now().Add(10 * time.Second)
	for p.backends[0].ready.Load() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if err := p.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Review(ctx, finding(event.Anomaly), nil); err != nil {
		t.Fatalf("review after restart: %v", err)
	}
	if n := lines.Load(); n < 2 {
		t.Errorf("saw %d starts in the log, want 2", n)
	}

	cancel()
	wait()
	if _, err := http.Get("http://127.0.0.1:" + itoa(port) + "/health"); err == nil {
		t.Error("llama-server still running after stop")
	}
}

func TestManagedArgs(t *testing.T) {
	zero := 0
	m := ManagedConfig{Model: "/m.gguf", GPULayers: &zero, Args: []string{"--flash-attn", "on"}}
	m.defaults()
	got := strings.Join(m.args(BackendConfig{Models: []string{"qwen3-4b", "other"}, Slots: 4}), " ")
	for _, want := range []string{"--alias qwen3-4b", "--port 8090", "--parallel 4", "--ctx-size 32768", "--n-gpu-layers 0", "--host 127.0.0.1"} {
		if !strings.Contains(got, want) {
			t.Errorf("args %q missing %q", got, want)
		}
	}
	if !strings.HasSuffix(got, "--flash-attn on") {
		t.Errorf("user args not last: %q", got)
	}
	if _, err := New(Config{Backends: []BackendConfig{{Name: "x", Models: []string{"m"}, Managed: &ManagedConfig{}}}}); err == nil {
		t.Error("managed backend without a model accepted")
	}
}

type writerFunc func([]byte)

func (f writerFunc) Write(p []byte) (int, error) { f(p); return len(p), nil }

func itoa(n int) string { return strconv.Itoa(n) }

// An on-demand backend starts with the first request, stops when idle and
// starts again for the next one.
func TestManagedOnDemand(t *testing.T) {
	model := filepath.Join(t.TempDir(), "m.gguf")
	os.WriteFile(model, []byte("gguf"), 0o644)
	port := freePort(t)
	p, err := New(Config{
		Backends: []BackendConfig{{Name: "big", Models: []string{"big"}, Managed: &ManagedConfig{
			Command: os.Args[0], Model: model, Port: port, Env: []string{"FLAPMON_FAKE_LLAMA=1"},
			StartTimeout: units.Duration(10 * time.Second), OnDemand: true, IdleStop: units.Duration(time.Second),
		}}},
		Explain:      &TierConfig{Models: []string{"big"}},
		QueueTimeout: units.Duration(100 * time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := p.Start(ctx, slog.New(slog.DiscardHandler))
	if err := p.WaitReady(ctx); err != nil || p.backends[0].ready.Load() {
		t.Fatalf("on-demand backend started early (%v)", err)
	}
	for round := range 2 {
		start := time.Now()
		if _, err := p.Review(ctx, finding(event.Anomaly), nil); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		t.Logf("round %d answered in %s", round, time.Since(start))
		deadline := time.Now().Add(10 * time.Second)
		for p.backends[0].ready.Load() && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if p.backends[0].ready.Load() {
			t.Fatal("still running after idling")
		}
		gone := false
		for !gone && time.Now().Before(deadline) {
			_, err := http.Get("http://127.0.0.1:" + itoa(port) + "/health")
			gone = err != nil
			time.Sleep(50 * time.Millisecond)
		}
		if !gone {
			t.Fatal("process still answering after idle stop")
		}
	}
	cancel()
	wait()
}
