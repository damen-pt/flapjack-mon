package export

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/damen-pt/flapmon/internal/module"
)

func init() { module.Exporters.Register("jsonl", newJSONL) }

// jsonlExporter writes hourly files, <dir>/<YYYY-MM-DD>/<HH>-event.jsonl
// and <HH>-activity.jsonl, by the hour the record was written. A closed
// hour is never touched again, so a batch job (DuckDB, a Parquet
// conversion) can pick it up. No Kafka needed.
type jsonlExporter struct {
	Dir string `json:"dir"`

	hour  string
	files map[string]*os.File
	bufs  map[string]*bufio.Writer
}

func newJSONL(raw json.RawMessage, env module.Env) (module.Exporter, error) {
	x := &jsonlExporter{}
	if err := module.Strict(raw, x); err != nil {
		return nil, err
	}
	if x.Dir == "" {
		return nil, fmt.Errorf("dir is required")
	}
	if !filepath.IsAbs(x.Dir) && env.ConfigDir != "" {
		x.Dir = filepath.Join(env.ConfigDir, x.Dir)
	}
	return x, nil
}

func (x *jsonlExporter) Name() string { return "jsonl " + x.Dir }

func (x *jsonlExporter) Export(_ context.Context, recs []module.Record) error {
	hour := time.Now().UTC().Format("2006-01-02/15")
	if hour != x.hour {
		if err := x.Close(); err != nil {
			return err
		}
		x.hour, x.files, x.bufs = hour, map[string]*os.File{}, map[string]*bufio.Writer{}
	}
	for _, r := range recs {
		w := x.bufs[r.Kind]
		if w == nil {
			path := filepath.Join(x.Dir, hour+"-"+r.Kind+".jsonl")
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				return err
			}
			f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
			if err != nil {
				return err
			}
			w = bufio.NewWriterSize(f, 1<<16)
			x.files[r.Kind], x.bufs[r.Kind] = f, w
		}
		w.Write(r.Value)
		w.WriteByte('\n')
	}
	for _, w := range x.bufs {
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}

func (x *jsonlExporter) Close() error {
	var first error
	for k, f := range x.files {
		if err := x.bufs[k].Flush(); err != nil && first == nil {
			first = err
		}
		if err := f.Close(); err != nil && first == nil {
			first = err
		}
	}
	x.files, x.bufs = nil, nil
	return first
}
