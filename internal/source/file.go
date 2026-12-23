package source

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/parse"
)

// fileSource reads a log file: syslog lines or JSON lines. With follow it
// tails the file like `tail -F`, reopening it after rotation; without, it
// reads to the end and stops (used by replay).
type fileSource struct {
	Path      string `json:"path"`
	Follow    bool   `json:"follow"`
	FromStart bool   `json:"from_start"` // when following, read existing content first
	Node      string `json:"node"`       // node name for lines that carry none

	log *slog.Logger
}

func newFile(raw json.RawMessage, env module.Env) (module.Source, error) {
	s := &fileSource{log: env.Log}
	if err := module.Strict(raw, s); err != nil {
		return nil, err
	}
	if s.Path == "" {
		return nil, errors.New("path is required")
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s, nil
}

// NewFile builds a file source directly, for replay.
func NewFile(path string, follow bool) module.Source {
	return &fileSource{Path: path, Follow: follow, FromStart: true, log: slog.Default()}
}

func (s *fileSource) Name() string { return "file " + s.Path }

func (s *fileSource) Run(ctx context.Context, in *module.Input) error {
	f, err := os.Open(s.Path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()
	if s.Follow && !s.FromStart {
		f.Seek(0, io.SeekEnd)
	}
	br := bufio.NewReaderSize(f, 256<<10)
	var partial strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err == nil {
			partial.WriteString(line)
			if e, ok := s.event(partial.String()); ok {
				if err := in.Send(ctx, e); err != nil {
					return nil
				}
			}
			partial.Reset()
			continue
		}
		if err != io.EOF {
			return err
		}
		partial.WriteString(line)
		if !s.Follow {
			if e, ok := s.event(partial.String()); ok {
				in.Send(ctx, e)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
		if s.rotated(f) {
			nf, err := os.Open(s.Path)
			if err != nil {
				continue // between rename and create
			}
			// Finish what the old file still has, then switch.
			rest, _ := io.ReadAll(f)
			for _, l := range strings.SplitAfter(partial.String()+string(rest), "\n") {
				if e, ok := s.event(l); ok {
					in.Send(ctx, e)
				}
			}
			partial.Reset()
			f.Close()
			f = nf
			br.Reset(f)
		}
	}
}

func (s *fileSource) rotated(f *os.File) bool {
	cur, err := f.Stat()
	if err != nil {
		return true
	}
	now, err := os.Stat(s.Path)
	if err != nil {
		return false
	}
	if !os.SameFile(cur, now) {
		return true
	}
	// Truncated in place (copytruncate).
	pos, _ := f.Seek(0, io.SeekCurrent)
	return now.Size() < pos
}

func (s *fileSource) event(line string) (event.Event, bool) {
	if strings.TrimSpace(line) == "" {
		return event.Event{}, false
	}
	e := parse.Line(line, "file", time.Now())
	if e.Node == "" {
		e.Node = s.Node
	}
	return e, true
}
