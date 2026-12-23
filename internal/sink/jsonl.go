package sink

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

func init() {
	module.Sinks.Register("jsonl", newJSONL)
	module.Sinks.Register("webhook", newWebhook)
}

// jsonl appends one JSON line per alert change: the sidecar file other
// services (Logstash, Filebeat, rsyslog imfile) pick up.
type jsonl struct {
	Path   string `json:"path"`
	Label  string `json:"name"`
	NoSync bool   `json:"no_fsync"`

	mu  sync.Mutex
	f   *os.File
	ino uint64
}

func newJSONL(raw json.RawMessage, env module.Env) (module.Sink, error) {
	s := &jsonl{}
	if err := module.Strict(raw, s); err != nil {
		return nil, err
	}
	if s.Path == "" {
		return nil, errors.New("path is required")
	}
	if !filepath.IsAbs(s.Path) && env.ConfigDir != "" {
		s.Path = filepath.Join(env.ConfigDir, s.Path)
	}
	if s.Label == "" {
		s.Label = "jsonl:" + s.Path
	}
	return s, nil
}

func (s *jsonl) Name() string { return s.Label }

func (s *jsonl) open() error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(s.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	s.f, s.ino = f, inode(f)
	return nil
}

func inode(f *os.File) uint64 {
	fi, err := f.Stat()
	if err != nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// rotated reports whether the path now points at a different file (moved
// away by logrotate without a SIGHUP).
func (s *jsonl) rotated() bool {
	fi, err := os.Stat(s.Path)
	if err != nil {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Ino) != s.ino
}

func (s *jsonl) Reopen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		s.f.Close()
		s.f = nil
	}
	return s.open()
}

func (s *jsonl) Write(_ context.Context, entries []event.OutboxEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil && s.rotated() {
		s.f.Close()
		s.f = nil
	}
	if s.f == nil {
		if err := s.open(); err != nil {
			return err
		}
	}
	w := bufio.NewWriter(s.f)
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if !s.NoSync {
		return s.f.Sync()
	}
	return nil
}

// webhook POSTs alert changes as a JSON array to a URL, optionally only some
// kinds, ops or severities.
type webhook struct {
	URL         string            `json:"url"`
	Label       string            `json:"name"`
	Headers     map[string]string `json:"headers"`
	Timeout     units.Duration    `json:"timeout"`
	Ops         []string          `json:"ops"`          // default opened, reopened, updated
	Kinds       []string          `json:"kinds"`        // default all
	MinSeverity string            `json:"min_severity"` // default low

	min    event.Level
	client *http.Client
}

func newWebhook(raw json.RawMessage, _ module.Env) (module.Sink, error) {
	s := &webhook{Timeout: units.Duration(10 * time.Second), Ops: []string{"opened", "reopened", "updated", "reviewed"}}
	if err := module.Strict(raw, s); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(s.URL, "http://") && !strings.HasPrefix(s.URL, "https://") {
		return nil, fmt.Errorf("url must be http(s)")
	}
	if s.MinSeverity != "" {
		l, err := event.ParseLevel(s.MinSeverity)
		if err != nil {
			return nil, err
		}
		s.min = l
	}
	if s.Label == "" {
		s.Label = "webhook:" + s.URL
	}
	s.client = &http.Client{Timeout: s.Timeout.D()}
	return s, nil
}

func (s *webhook) Name() string { return s.Label }

func (s *webhook) Write(ctx context.Context, entries []event.OutboxEntry) error {
	var send []event.OutboxEntry
	for _, e := range entries {
		var a struct {
			Kind     string      `json:"kind"`
			Severity event.Level `json:"severity"`
		}
		json.Unmarshal(e.Alert, &a)
		if (len(s.Ops) > 0 && !slices.Contains(s.Ops, e.Op)) ||
			(len(s.Kinds) > 0 && !slices.Contains(s.Kinds, a.Kind)) || a.Severity < s.min {
			continue
		}
		send = append(send, e)
	}
	if len(send) == 0 {
		return nil
	}
	body, err := json.Marshal(send)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range s.Headers {
		req.Header.Set(k, os.ExpandEnv(v))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
