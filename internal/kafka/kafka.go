//go:build kafka

// Package kafka connects Flapmon to Kafka: a source that consumes log
// topics in a consumer group, a sink for alert changes, and an exporter for
// processed events and sealed activity summaries. It uses franz-go (pure
// Go), and is built only with -tags kafka, so the default binary keeps its
// single dependency.
package kafka

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/parse"
)

func init() {
	module.Sources.Register("kafka", newSource)
	module.Sinks.Register("kafka", newSink)
	module.Exporters.Register("kafka", newExporter)
}

// Conn is what every Kafka module needs to reach the brokers.
type Conn struct {
	Brokers  []string `json:"brokers"`
	ClientID string   `json:"client_id,omitempty"` // default flapmon
	TLS      bool     `json:"tls,omitempty"`       // system roots; plain TCP otherwise
}

func (c Conn) opts() ([]kgo.Opt, error) {
	if len(c.Brokers) == 0 {
		return nil, fmt.Errorf("brokers is required")
	}
	id := c.ClientID
	if id == "" {
		id = "flapmon"
	}
	o := []kgo.Opt{kgo.SeedBrokers(c.Brokers...), kgo.ClientID(id)}
	if c.TLS {
		o = append(o, kgo.DialTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}))
	}
	return o, nil
}

// source consumes log records. A JSON object is read like the http
// source's (Logstash, Vector, rsyslog JSON templates, with the same "map");
// anything else as a syslog line. The record key, when set, names the node
// if the record doesn't.
//
// Offsets are committed after the records are queued to the pipeline:
// at-least-once, and a restart re-reads at most the queue's worth.
type source struct {
	Conn
	Topics []string       `json:"topics"`
	Group  string         `json:"group,omitempty"` // default flapmon
	Start  string         `json:"start,omitempty"` // earliest | latest (default): where a new group begins
	Map    *parse.Mapping `json:"map,omitempty"`
	Source string         `json:"source,omitempty"` // the events' source (default kafka)

	log *slog.Logger
}

func newSource(raw json.RawMessage, env module.Env) (module.Source, error) {
	s := &source{Group: "flapmon", Start: "latest", Source: "kafka", log: env.Log}
	if err := module.Strict(raw, s); err != nil {
		return nil, err
	}
	if len(s.Topics) == 0 {
		return nil, fmt.Errorf("topics is required")
	}
	if s.Start != "earliest" && s.Start != "latest" {
		return nil, fmt.Errorf("start must be earliest or latest")
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s, nil
}

func (s *source) Name() string { return "kafka " + strings.Join(s.Topics, ",") }

func (s *source) Run(ctx context.Context, in *module.Input) error {
	opts, err := s.opts()
	if err != nil {
		return err
	}
	start := kgo.NewOffset().AtEnd()
	if s.Start == "earliest" {
		start = kgo.NewOffset().AtStart()
	}
	opts = append(opts, kgo.ConsumerGroup(s.Group), kgo.ConsumeTopics(s.Topics...), kgo.ConsumeResetOffset(start),
		kgo.DisableAutoCommit(), kgo.BlockRebalanceOnPoll())
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return err
	}
	defer cl.Close()
	s.log.Info("kafka source consuming", "topics", s.Topics, "group", s.Group, "brokers", s.Brokers)
	lastErr := time.Time{}
	for ctx.Err() == nil {
		fetches := cl.PollRecords(ctx, 5000)
		if fetches.IsClientClosed() || ctx.Err() != nil {
			break
		}
		fetches.EachError(func(topic string, part int32, err error) {
			if time.Since(lastErr) > time.Minute { // brokers down: say so, once a minute
				s.log.Warn("kafka fetch", "topic", topic, "partition", part, "err", err)
				lastErr = time.Now()
			}
		})
		now := time.Now()
		var sendErr error
		fetches.EachRecord(func(r *kgo.Record) {
			if sendErr != nil {
				return
			}
			sendErr = in.Send(ctx, s.event(r, now))
		})
		if sendErr != nil {
			break
		}
		if err := cl.CommitUncommittedOffsets(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("kafka commit", "err", err)
		}
		cl.AllowRebalance()
	}
	cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl.CommitUncommittedOffsets(cctx)
	return nil
}

func (s *source) event(r *kgo.Record, now time.Time) event.Event {
	v := strings.TrimSpace(string(r.Value))
	var e event.Event
	if strings.HasPrefix(v, "{") {
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(v))
		dec.UseNumber()
		if dec.Decode(&m) == nil {
			e = parse.FromMapWith(m, s.Source, string(r.Key), now, s.Map)
			return e
		}
	}
	e, _ = parse.Syslog(v, now)
	e.Source = s.Source
	if e.Node == "" {
		e.Node = string(r.Key)
	}
	return e
}

func produceOpts(c Conn) ([]kgo.Opt, error) {
	opts, err := c.opts()
	if err != nil {
		return nil, err
	}
	return append(opts, kgo.RequiredAcks(kgo.AllISRAcks()), kgo.ProducerBatchCompression(kgo.ZstdCompression()),
		kgo.ProducerLinger(50*time.Millisecond), kgo.RecordDeliveryTimeout(30*time.Second)), nil
}

// sink publishes alert changes from the outbox, keyed by alert id so one
// alert's changes stay in order on one partition.
type sink struct {
	Conn
	Topic string `json:"topic"`

	cl *kgo.Client
}

func newSink(raw json.RawMessage, _ module.Env) (module.Sink, error) {
	s := &sink{}
	if err := module.Strict(raw, s); err != nil {
		return nil, err
	}
	if s.Topic == "" {
		return nil, fmt.Errorf("topic is required")
	}
	opts, err := produceOpts(s.Conn)
	if err != nil {
		return nil, err
	}
	if s.cl, err = kgo.NewClient(opts...); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *sink) Name() string { return "kafka " + s.Topic }

type outboxRow struct {
	Seq     int64           `json:"seq"`
	Op      string          `json:"op"`
	Time    string          `json:"time"`
	AlertID string          `json:"alert_id"`
	Alert   json.RawMessage `json:"alert"`
}

func (s *sink) Write(ctx context.Context, entries []event.OutboxEntry) error {
	recs := make([]*kgo.Record, 0, len(entries))
	for _, e := range entries {
		b, err := json.Marshal(outboxRow{Seq: e.Seq, Op: e.Op, Time: e.Time.UTC().Format("2006-01-02 15:04:05.000"), AlertID: e.AlertID, Alert: e.Alert})
		if err != nil {
			return err
		}
		recs = append(recs, &kgo.Record{Topic: s.Topic, Key: []byte(e.AlertID), Value: b})
	}
	return s.cl.ProduceSync(ctx, recs...).FirstErr()
}

func (s *sink) Close() error { s.cl.Close(); return nil }

// exporter publishes exported records: events keyed by node (each node's
// lines in order on one partition), activity summaries keyed by kind|key.
type exporter struct {
	Conn
	Topics map[string]string `json:"topics"` // record kind → topic: {"event": "flapmon.events", "activity": "flapmon.activity"}

	cl *kgo.Client
}

func newExporter(raw json.RawMessage, _ module.Env) (module.Exporter, error) {
	x := &exporter{}
	if err := module.Strict(raw, x); err != nil {
		return nil, err
	}
	if len(x.Topics) == 0 {
		return nil, fmt.Errorf(`topics is required, e.g. {"event": "flapmon.events", "activity": "flapmon.activity"}`)
	}
	opts, err := produceOpts(x.Conn)
	if err != nil {
		return nil, err
	}
	if x.cl, err = kgo.NewClient(opts...); err != nil {
		return nil, err
	}
	return x, nil
}

func (x *exporter) Name() string { return "kafka " + strings.Join(x.Conn.Brokers, ",") }

func (x *exporter) Export(ctx context.Context, recs []module.Record) error {
	out := make([]*kgo.Record, 0, len(recs))
	for _, r := range recs {
		topic := x.Topics[r.Kind]
		if topic == "" {
			continue
		}
		out = append(out, &kgo.Record{Topic: topic, Key: []byte(r.Key), Value: r.Value})
	}
	if len(out) == 0 {
		return nil
	}
	return x.cl.ProduceSync(ctx, out...).FirstErr()
}

func (x *exporter) Close() error { x.cl.Close(); return nil }
