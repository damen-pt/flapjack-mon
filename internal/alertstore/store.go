// Package alertstore is where alerts live. Store is the interface the rest
// of Flapmon uses; SQLite is the first implementation. Every alert change is
// written to an outbox in the same transaction, and sinks read the outbox
// with their own cursors, so outputs can be added or removed without losing
// alerts.
package alertstore

import (
	"context"
	"crypto/rand"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

// Store is everything the daemon and CLI need from alert storage.
type Store interface {
	// Touch folds a finding into the newest open, acked or muted alert with
	// the same fingerprint. found is false when there is none; the caller
	// then triages and calls Create.
	Touch(ctx context.Context, f event.Finding, muted bool) (a event.Alert, found bool, err error)
	Create(ctx context.Context, f event.Finding, v *event.Verdict, context []event.Event, state event.State) (event.Alert, error)
	CreateWith(ctx context.Context, n NewAlert) (event.Alert, error)
	// SetReview records a review state (failed, skipped) without a verdict.
	SetReview(ctx context.Context, id, review string) error
	// AddShadow attaches candidate models' verdicts; no outbox entry.
	AddShadow(ctx context.Context, id string, sv []event.ShadowVerdict) error
	// Similar returns past alerts like f (same fingerprint first, then the
	// same detector) that an admin has acted on, newest first.
	Similar(ctx context.Context, f event.Finding, exclude string, limit int) ([]event.Precedent, error)
	// Incidents lists groups of related alerts seen since a time.
	Incidents(ctx context.Context, since time.Time, minAlerts int) ([]Incident, error)
	// Outcomes returns alerts with a verdict and what admins did with them.
	Outcomes(ctx context.Context, since time.Time) ([]Outcome, error)
	// Review attaches a verdict to an alert stored without one (it was
	// muted, or the models were busy). Same severity rule as Create.
	Review(ctx context.Context, id string, v *event.Verdict, context []event.Event) (event.Alert, error)

	Query(ctx context.Context, q Query) ([]event.Alert, error)
	Get(ctx context.Context, id string) (event.Alert, error) // id may be a unique prefix
	Transition(ctx context.Context, id string, to event.State, n event.Note) (event.Alert, error)
	Label(ctx context.Context, id string, n event.Note) error
	Stats(ctx context.Context, since time.Time, by []string) ([]StatRow, error)

	AddMute(ctx context.Context, m Mute) (Mute, error)
	Mutes(ctx context.Context, includeExpired bool) ([]Mute, error)
	DeleteMute(ctx context.Context, id string) error

	OutboxAfter(ctx context.Context, seq int64, limit int) ([]event.OutboxEntry, error)
	Cursor(ctx context.Context, sink string) (int64, error)
	SetCursor(ctx context.Context, sink string, seq int64) error
	LastSeq(ctx context.Context) (int64, error)
	// Changed is signalled after every outbox write in this process.
	Changed() <-chan struct{}

	Vacuum(ctx context.Context, r Retention, activeSinks []string) (VacuumResult, error)
	Close() error
}

// Query selects alerts. Zero fields match everything.
type Query struct {
	Since, Until time.Time
	States       []event.State
	Kinds        []event.Kind
	Severities   []event.Level
	MinSeverity  event.Level
	Nodes        []string // globs: "r12n*"
	Detector     string   // glob: "rule:ssh.*"
	Labels       map[string]string
	Incident     string
	Review       string // pending | done | failed | skipped
	Text         string // full-text search over summary and explanation
	Limit        int    // default 100
}

// NewAlert is what CreateWith stores.
type NewAlert struct {
	Finding  event.Finding
	Verdict  *event.Verdict
	Context  []event.Event
	State    event.State
	Review   string // event.ReviewPending etc.; "" without triage
	Incident string // default: the alert's own id
	Runbook  string
}

// Incident is a group of related alerts.
type Incident struct {
	ID        string      `json:"id"`
	First     time.Time   `json:"first_seen"`
	Last      time.Time   `json:"last_seen"`
	Alerts    int         `json:"alerts"`
	Open      int         `json:"open"`
	Nodes     int         `json:"nodes"`
	Severity  event.Level `json:"severity"`
	Kinds     []string    `json:"kinds"`
	Detectors []string    `json:"detectors"`
	Summary   string      `json:"summary"` // the first alert's
}

// Outcome is an alert's verdict next to the admins' actions on it.
type Outcome struct {
	ID       string         `json:"id"`
	Kind     event.Kind     `json:"kind"`
	State    event.State    `json:"state"`
	Detector string         `json:"detector"`
	Verdict  *event.Verdict `json:"verdict"`
	Actions  []string       `json:"actions"` // ack, resolve, mute, label:<text>
}

type StatRow struct {
	Keys  map[string]string `json:"keys"`
	Count int64             `json:"alerts"`
	Hits  int64             `json:"occurrences"`
}

// Mute silences matching findings until a time. All set fields must match;
// fields are globs.
type Mute struct {
	ID          string    `json:"id"`
	Created     time.Time `json:"created"`
	Until       time.Time `json:"until"`
	Actor       string    `json:"actor"`
	Reason      string    `json:"reason,omitempty"`
	Detector    string    `json:"detector,omitempty"`
	Node        string    `json:"node,omitempty"`
	Kind        string    `json:"kind,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
}

func (m Mute) Active(now time.Time) bool { return now.Before(m.Until) }

// Matches reports whether the mute covers the finding: every set field must
// match, and for nodes, at least one of the finding's nodes.
func (m Mute) Matches(f event.Finding) bool {
	glob := func(pat, s string) bool {
		if pat == "" {
			return true
		}
		ok, _ := path.Match(pat, s)
		return ok
	}
	if !glob(m.Detector, f.Detector) || !glob(m.Kind, string(f.Kind)) || !glob(m.Fingerprint, f.Fingerprint) {
		return false
	}
	if m.Node != "" && !slices.ContainsFunc(f.Nodes, func(n string) bool { return glob(m.Node, n) }) {
		return false
	}
	return m.Detector != "" || m.Node != "" || m.Kind != "" || m.Fingerprint != ""
}

type Retention struct {
	Alerts   time.Duration // resolved and stale alerts older than this are deleted
	Evidence time.Duration // evidence and context rows older than this are deleted
	Outbox   time.Duration // outbox rows older than this are deleted even if a sink lags
	// OutboxMin keeps delivered rows at least this long (default 1h), for
	// `alerts tail --from-start` and sinks added with "from": "start".
	OutboxMin time.Duration
}

type VacuumResult struct {
	Alerts, Evidence, Outbox, Mutes int64
}

// NewID returns a sortable id: a prefix, 48 bits of milliseconds and 80
// random bits in Crockford base32 (a ULID).
func NewID(prefix string, t time.Time) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var b [16]byte
	ms := uint64(t.UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	rand.Read(b[6:])
	// 128 bits → 26 base32 characters.
	var out [26]byte
	var acc uint64
	bits, j := 0, 0
	// Leading 2 bits pad to 130.
	acc, bits = 0, 2
	for _, x := range b {
		acc = acc<<8 | uint64(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[j] = alphabet[(acc>>uint(bits))&31]
			j++
		}
	}
	return prefix + strings.ToLower(string(out[:j]))
}
