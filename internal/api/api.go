// Package api is the daemon's small read-only HTTP API: recent raw lines
// from the ring and the daemon's counters, for flapmon mcp and flapmon ask.
// The ring holds raw logs, so it listens on loopback unless told otherwise
// and can require a bearer token.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/ring"
)

type Config struct {
	Listen   string `json:"listen"`              // e.g. 127.0.0.1:8515
	TokenEnv string `json:"token_env,omitempty"` // env var holding a bearer token
}

type Server struct {
	cfg   Config
	ring  *ring.Ring
	stats func() any
	token string
}

func New(cfg Config, rg *ring.Ring, stats func() any) (*Server, error) {
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, ring: rg, stats: stats}
	if cfg.TokenEnv != "" {
		s.token = os.Getenv(cfg.TokenEnv)
	}
	if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && s.token == "" {
		return nil, errors.New("api: listening beyond loopback needs token_env")
	}
	return s, nil
}

// Handler serves the API's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/logs", s.logs)
	mux.HandleFunc("GET /v1/peers", s.peers)
	mux.HandleFunc("GET /v1/stats", func(w http.ResponseWriter, r *http.Request) { reply(w, s.stats()) })
	return s.auth(mux)
}

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{Addr: s.cfg.Listen, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) auth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

const (
	defaultMinutes = 10
	maxMinutes     = 120
	defaultLimit   = 200
	maxLimit       = 1000
)

// window reads at (RFC 3339, default now) and minutes (± window, default
// 10, at most 120). A malformed value is an error, not a silent default, so
// the caller (often a model) learns its query wasn't what it asked for. A
// window over the maximum is cut to it; the minutes used are in the
// Flapmon-Window-Minutes header.
func window(w http.ResponseWriter, r *http.Request) (time.Time, time.Duration, bool) {
	q := r.URL.Query()
	at := time.Now()
	if v := q.Get("at"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			http.Error(w, "at: want an RFC 3339 time such as 2026-12-17T00:02:59Z", http.StatusBadRequest)
			return at, 0, false
		}
		at = t
	}
	minutes, ok := count(w, q.Get("minutes"), "minutes", defaultMinutes, maxMinutes)
	if !ok {
		return at, 0, false
	}
	w.Header().Set("Flapmon-Window-Minutes", strconv.Itoa(minutes))
	return at, time.Duration(minutes) * time.Minute, true
}

// count reads a positive whole number: empty or 0 is the default, more
// than max is max, anything else malformed is a 400.
func count(w http.ResponseWriter, v, name string, def, max int) (int, bool) {
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		http.Error(w, fmt.Sprintf("%s: want a whole number up to %d", name, max), http.StatusBadRequest)
		return 0, false
	}
	if n == 0 {
		return def, true
	}
	return min(n, max), true
}

// GET /v1/logs?node=N&at=&minutes=&grep=&limit=
func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	node := r.URL.Query().Get("node")
	if node == "" {
		http.Error(w, "node is required", http.StatusBadRequest)
		return
	}
	at, win, ok := window(w, r)
	if !ok {
		return
	}
	limit, ok := count(w, r.URL.Query().Get("limit"), "limit", defaultLimit, maxLimit)
	if !ok {
		return
	}
	grep := strings.ToLower(r.URL.Query().Get("grep"))
	var out []event.Event
	for _, e := range s.ring.Around(node, at, win, 0, nil) {
		if grep == "" || strings.Contains(strings.ToLower(e.Message), grep) {
			e.Raw, e.Fields = "", nil
			out = append(out, e)
		}
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	reply(w, out)
}

// GET /v1/peers?text=T&at=&minutes= : lines containing text, per node.
func (s *Server) peers(w http.ResponseWriter, r *http.Request) {
	text := strings.ToLower(r.URL.Query().Get("text"))
	if text == "" {
		http.Error(w, "text is required", http.StatusBadRequest)
		return
	}
	at, win, ok := window(w, r)
	if !ok {
		return
	}
	counts := map[string]int{}
	s.ring.Scan(at, win, func(e *event.Event) {
		if strings.Contains(strings.ToLower(e.Message), text) {
			counts[e.Node]++
		}
	})
	reply(w, counts)
}
