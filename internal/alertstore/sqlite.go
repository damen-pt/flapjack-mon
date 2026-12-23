package alertstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/sqlitedb"
)

// ErrNotFound is returned for unknown alert or mute ids.
var ErrNotFound = errors.New("not found")

// migrations are applied in order; PRAGMA user_version records how many ran.
var migrations = []string{
	`
CREATE TABLE alerts (
  id               TEXT PRIMARY KEY,
  fingerprint      TEXT NOT NULL,
  first_seen       INTEGER NOT NULL,
  last_seen        INTEGER NOT NULL,
  count            INTEGER NOT NULL DEFAULT 1,
  state            TEXT NOT NULL DEFAULT 'open',
  severity         INTEGER NOT NULL,
  severity_src     TEXT NOT NULL,
  kind             TEXT NOT NULL,
  detector         TEXT NOT NULL,
  summary          TEXT NOT NULL,
  explanation      TEXT NOT NULL DEFAULT '',
  suggested_action TEXT NOT NULL DEFAULT '',
  model            TEXT NOT NULL DEFAULT '',
  labels           TEXT NOT NULL DEFAULT '{}',
  finding          TEXT NOT NULL DEFAULT '{}',
  verdict          TEXT
);
CREATE INDEX alerts_state_seen ON alerts(state, last_seen);
CREATE INDEX alerts_fp ON alerts(fingerprint, state);
CREATE INDEX alerts_last_seen ON alerts(last_seen);

CREATE TABLE alert_nodes (
  alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  node     TEXT NOT NULL,
  PRIMARY KEY (alert_id, node)
);
CREATE INDEX alert_nodes_node ON alert_nodes(node);

CREATE TABLE evidence (
  alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  seq      INTEGER NOT NULL,
  role     TEXT NOT NULL,          -- evidence | context
  time     INTEGER NOT NULL,
  event    TEXT NOT NULL,
  PRIMARY KEY (alert_id, seq)
);

CREATE TABLE notes (
  alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  time     INTEGER NOT NULL,
  actor    TEXT NOT NULL,
  action   TEXT NOT NULL,          -- ack | mute | resolve | reopen | label
  text     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX notes_alert ON notes(alert_id);

CREATE TABLE mutes (
  id          TEXT PRIMARY KEY,
  created     INTEGER NOT NULL,
  until       INTEGER NOT NULL,
  actor       TEXT NOT NULL,
  reason      TEXT NOT NULL DEFAULT '',
  detector    TEXT NOT NULL DEFAULT '',
  node        TEXT NOT NULL DEFAULT '',
  kind        TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT ''
);

CREATE TABLE outbox (
  seq      INTEGER PRIMARY KEY AUTOINCREMENT,
  time     INTEGER NOT NULL,
  alert_id TEXT NOT NULL,
  op       TEXT NOT NULL,
  doc      TEXT NOT NULL
);
CREATE INDEX outbox_time ON outbox(time);

CREATE TABLE sink_cursors (
  sink    TEXT PRIMARY KEY,
  seq     INTEGER NOT NULL,
  updated INTEGER NOT NULL
);

CREATE VIRTUAL TABLE alerts_fts USING fts5(summary, explanation, content='alerts', content_rowid='rowid');
CREATE TRIGGER alerts_fts_ai AFTER INSERT ON alerts BEGIN
  INSERT INTO alerts_fts(rowid, summary, explanation) VALUES (new.rowid, new.summary, new.explanation);
END;
CREATE TRIGGER alerts_fts_ad AFTER DELETE ON alerts BEGIN
  INSERT INTO alerts_fts(alerts_fts, rowid, summary, explanation) VALUES ('delete', old.rowid, old.summary, old.explanation);
END;
CREATE TRIGGER alerts_fts_au AFTER UPDATE OF summary, explanation ON alerts BEGIN
  INSERT INTO alerts_fts(alerts_fts, rowid, summary, explanation) VALUES ('delete', old.rowid, old.summary, old.explanation);
  INSERT INTO alerts_fts(rowid, summary, explanation) VALUES (new.rowid, new.summary, new.explanation);
END;
`,
	`
ALTER TABLE alerts ADD COLUMN review TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN incident TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN runbook TEXT NOT NULL DEFAULT '';
CREATE INDEX alerts_incident ON alerts(incident);
CREATE INDEX alerts_review ON alerts(review);
`,
}

// SQLite is the SQLite-backed Store. Writes are serialised on one
// connection; WAL mode lets the CLI read while the daemon writes.
type SQLite struct {
	db      *sql.DB
	changed chan struct{}
	now     func() time.Time
}

// Options for Open.
type Options struct {
	ReadOnly bool
}

// Open opens (and creates, unless read-only) the database at file.
func Open(file string, opt Options) (*SQLite, error) {
	db, err := sqlitedb.Open(file, opt.ReadOnly, migrations)
	if err != nil {
		return nil, err
	}
	return &SQLite{db: db, changed: make(chan struct{}, 1), now: time.Now}, nil
}

func (s *SQLite) Close() error { return s.db.Close() }

func (s *SQLite) Changed() <-chan struct{} { return s.changed }

func (s *SQLite) signal() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

// countMilestone reports whether going from a to b crosses 10, 100, 1000…;
// those count changes are worth an "updated" outbox entry, the rest aren't.
func countMilestone(a, b int64) bool {
	for m := int64(10); m <= b; m *= 10 {
		if a < m && b >= m {
			return true
		}
	}
	return false
}

func (s *SQLite) Touch(ctx context.Context, f event.Finding, muted bool) (event.Alert, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return event.Alert{}, false, err
	}
	defer tx.Rollback()
	var id string
	var state event.State
	var count int64
	err = tx.QueryRowContext(ctx, `SELECT id, state, count FROM alerts
		WHERE fingerprint = ? AND state IN ('open','acked','muted')
		ORDER BY last_seen DESC LIMIT 1`, f.Fingerprint).Scan(&id, &state, &count)
	if errors.Is(err, sql.ErrNoRows) {
		return event.Alert{}, false, nil
	}
	if err != nil {
		return event.Alert{}, false, err
	}
	n := max(f.Count, 1)
	if _, err := tx.ExecContext(ctx, `UPDATE alerts SET count = count + ?, last_seen = max(last_seen, ?) WHERE id = ?`,
		n, ms(f.Time), id); err != nil {
		return event.Alert{}, false, err
	}
	added, err := addNodes(ctx, tx, id, f.Nodes)
	if err != nil {
		return event.Alert{}, false, err
	}
	if added > 0 {
		if err := addEvidence(ctx, tx, id, "evidence", f.Evidence, 50); err != nil {
			return event.Alert{}, false, err
		}
	}
	op := ""
	switch {
	case state == event.Muted && !muted:
		// The mute that silenced it has expired.
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET state = 'open' WHERE id = ?`, id); err != nil {
			return event.Alert{}, false, err
		}
		op = "reopened"
	case state != event.Muted && !muted && (added > 0 || countMilestone(count, count+n)):
		op = "updated"
	}
	if op != "" {
		if err := s.outbox(ctx, tx, id, op); err != nil {
			return event.Alert{}, false, err
		}
	}
	a, err := getAlert(ctx, tx, id, false)
	if err != nil {
		return event.Alert{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return event.Alert{}, false, err
	}
	if op != "" {
		s.signal()
	}
	return a, true, nil
}

func addNodes(ctx context.Context, tx *sql.Tx, id string, nodes []string) (int64, error) {
	var added int64
	for _, n := range nodes {
		if n == "" {
			continue
		}
		r, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO alert_nodes(alert_id, node) VALUES (?, ?)`, id, n)
		if err != nil {
			return 0, err
		}
		c, _ := r.RowsAffected()
		added += c
	}
	return added, nil
}

func addEvidence(ctx context.Context, tx *sql.Tx, id, role string, events []event.Event, max int) error {
	var next int
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(seq), -1) + 1, count(*) FROM evidence WHERE alert_id = ?`, id).Scan(&next, new(int)); err != nil {
		return err
	}
	if role == "evidence" && next >= max {
		return nil
	}
	for _, e := range events {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO evidence(alert_id, seq, role, time, event) VALUES (?, ?, ?, ?, ?)`,
			id, next, role, ms(e.Time), string(b)); err != nil {
			return err
		}
		next++
	}
	return nil
}

func (s *SQLite) Create(ctx context.Context, f event.Finding, v *event.Verdict, context []event.Event, state event.State) (event.Alert, error) {
	review := ""
	if v != nil {
		review = event.ReviewDone
	}
	return s.CreateWith(ctx, NewAlert{Finding: f, Verdict: v, Context: context, State: state, Review: review})
}

func (s *SQLite) CreateWith(ctx context.Context, n NewAlert) (event.Alert, error) {
	f, v, context, state := n.Finding, n.Verdict, n.Context, n.State
	if state == "" {
		state = event.Open
	}
	sev, src := f.Severity, "detector"
	if strings.HasPrefix(f.Detector, "rule:") {
		src = "rule"
	}
	var explanation, action, model string
	if v != nil {
		explanation, action, model = v.Explanation, v.SuggestedAction, v.Model
		if v.Severity > sev && model != "" {
			sev, src = v.Severity, "model" // the model may raise severity, never lower it
		}
	}
	id := NewID("a-", f.Time)
	incident := n.Incident
	if incident == "" {
		incident = id
	}
	labels, _ := json.Marshal(f.Labels)
	evidence := f.Evidence
	f.Evidence = nil
	finding, _ := json.Marshal(f)
	var verdict any
	if v != nil {
		b, _ := json.Marshal(v)
		verdict = string(b)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return event.Alert{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO alerts
		(id, fingerprint, first_seen, last_seen, count, state, severity, severity_src, kind, detector,
		 summary, explanation, suggested_action, model, labels, finding, verdict, review, incident, runbook)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, f.Fingerprint, ms(f.Time), ms(f.Time), max(f.Count, 1), state, int(sev), src, f.Kind, f.Detector,
		f.Summary, explanation, action, model, string(labels), string(finding), verdict, n.Review, incident, n.Runbook); err != nil {
		return event.Alert{}, err
	}
	if _, err := addNodes(ctx, tx, id, f.Nodes); err != nil {
		return event.Alert{}, err
	}
	if err := addEvidence(ctx, tx, id, "evidence", evidence, 50); err != nil {
		return event.Alert{}, err
	}
	if err := addEvidence(ctx, tx, id, "context", context, 0); err != nil {
		return event.Alert{}, err
	}
	if state != event.Muted {
		if err := s.outbox(ctx, tx, id, "opened"); err != nil {
			return event.Alert{}, err
		}
	}
	a, err := getAlert(ctx, tx, id, false)
	if err != nil {
		return event.Alert{}, err
	}
	if err := tx.Commit(); err != nil {
		return event.Alert{}, err
	}
	s.signal()
	return a, nil
}

func (s *SQLite) Review(ctx context.Context, id string, v *event.Verdict, context []event.Event) (event.Alert, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return event.Alert{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return event.Alert{}, err
	}
	defer tx.Rollback()
	a, err := getAlert(ctx, tx, id, false)
	if err != nil {
		return a, err
	}
	sev, src := a.Severity, a.SeveritySource
	if v.Severity > sev && v.Model != "" {
		sev, src = v.Severity, "model" // the model may raise severity, never lower it
	}
	if _, err := tx.ExecContext(ctx, `UPDATE alerts SET explanation = ?, suggested_action = ?, model = ?, verdict = ?,
		severity = ?, severity_src = ?, review = 'done' WHERE id = ?`,
		v.Explanation, v.SuggestedAction, v.Model, string(b), int(sev), src, id); err != nil {
		return a, err
	}
	var hasContext bool
	tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM evidence WHERE alert_id = ? AND role = 'context')`, id).Scan(&hasContext)
	if !hasContext {
		if err := addEvidence(ctx, tx, id, "context", context, 0); err != nil {
			return a, err
		}
	}
	if a.State != event.Muted {
		if err := s.outbox(ctx, tx, id, "reviewed"); err != nil {
			return a, err
		}
	}
	if a, err = getAlert(ctx, tx, id, false); err != nil {
		return a, err
	}
	if err := tx.Commit(); err != nil {
		return a, err
	}
	s.signal()
	return a, nil
}

// outbox records the alert's current state as one change.
func (s *SQLite) outbox(ctx context.Context, tx *sql.Tx, id, op string) error {
	a, err := getAlert(ctx, tx, id, false)
	if err != nil {
		return err
	}
	a.Finding = nil
	doc, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO outbox(time, alert_id, op, doc) VALUES (?, ?, ?, ?)`, ms(s.now()), id, op, string(doc))
	return err
}

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

const alertCols = `id, fingerprint, first_seen, last_seen, count, state, severity, severity_src, kind, detector,
	summary, explanation, suggested_action, model, finding, verdict, review, incident, runbook,
	(SELECT group_concat(node, ',') FROM (SELECT node FROM alert_nodes WHERE alert_id = alerts.id ORDER BY node))`

func scanAlert(sc interface{ Scan(...any) error }, full bool) (event.Alert, error) {
	var a event.Alert
	var first, last int64
	var sev int
	var finding string
	var verdict, nodes sql.NullString
	if err := sc.Scan(&a.ID, &a.Fingerprint, &first, &last, &a.Count, &a.State, &sev, &a.SeveritySource,
		&a.Kind, &a.Detector, &a.Summary, &a.Explanation, &a.SuggestedAction, &a.Model, &finding, &verdict, &a.Review, &a.Incident, &a.Runbook, &nodes); err != nil {
		return a, err
	}
	a.FirstSeen, a.LastSeen, a.Severity = fromMS(first), fromMS(last), event.Level(sev)
	a.Advisory = a.Model != ""
	if nodes.Valid && nodes.String != "" {
		a.Nodes = strings.Split(nodes.String, ",")
	}
	if verdict.Valid {
		var v event.Verdict
		if json.Unmarshal([]byte(verdict.String), &v) == nil {
			a.Verdict = &v
		}
	}
	if full {
		var f event.Finding
		if json.Unmarshal([]byte(finding), &f) == nil {
			a.Finding = &f
		}
	}
	return a, nil
}

func getAlert(ctx context.Context, q querier, id string, full bool) (event.Alert, error) {
	a, err := scanAlert(q.QueryRowContext(ctx, `SELECT `+alertCols+` FROM alerts WHERE id = ?`, id), full)
	if errors.Is(err, sql.ErrNoRows) {
		return a, fmt.Errorf("alert %s: %w", id, ErrNotFound)
	}
	return a, err
}

// resolveID expands a unique id prefix.
func resolveID(ctx context.Context, q querier, id string) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM alerts WHERE id >= ? AND id < ? LIMIT 2`, id, id+"\U0010FFFF")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		ids = append(ids, s)
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("alert %s: %w", id, ErrNotFound)
	case 1:
		return ids[0], nil
	}
	if slices.Contains(ids, id) {
		return id, nil
	}
	return "", fmt.Errorf("alert id %s is ambiguous; give more characters", id)
}

func (s *SQLite) Get(ctx context.Context, id string) (event.Alert, error) {
	id, err := resolveID(ctx, s.db, id)
	if err != nil {
		return event.Alert{}, err
	}
	a, err := getAlert(ctx, s.db, id, true)
	if err != nil {
		return a, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT role, event FROM evidence WHERE alert_id = ? ORDER BY seq`, id)
	if err != nil {
		return a, err
	}
	for rows.Next() {
		var role, doc string
		if err := rows.Scan(&role, &doc); err != nil {
			rows.Close()
			return a, err
		}
		var e event.Event
		if json.Unmarshal([]byte(doc), &e) != nil {
			continue
		}
		if role == "context" {
			e.SetField("flapmon.role", "context")
		}
		a.Evidence = append(a.Evidence, e)
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT time, actor, action, text FROM notes WHERE alert_id = ? ORDER BY time`, id)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	for rows.Next() {
		var n event.Note
		var t int64
		if err := rows.Scan(&t, &n.Actor, &n.Action, &n.Text); err != nil {
			return a, err
		}
		n.Time = fromMS(t)
		a.Notes = append(a.Notes, n)
	}
	return a, rows.Err()
}

func globToLike(g string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`, `*`, `%`, `?`, `_`)
	return r.Replace(g)
}

func (s *SQLite) Query(ctx context.Context, q Query) ([]event.Alert, error) {
	var where []string
	var args []any
	add := func(clause string, a ...any) {
		where = append(where, clause)
		args = append(args, a...)
	}
	if !q.Since.IsZero() {
		add(`last_seen >= ?`, ms(q.Since))
	}
	if !q.Until.IsZero() {
		add(`first_seen <= ?`, ms(q.Until))
	}
	in := func(col string, vals []string) {
		if len(vals) == 0 {
			return
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")
		a := make([]any, len(vals))
		for i, v := range vals {
			a[i] = v
		}
		add(col+` IN (`+ph+`)`, a...)
	}
	var states, kinds []string
	for _, st := range q.States {
		states = append(states, string(st))
	}
	for _, k := range q.Kinds {
		kinds = append(kinds, string(k))
	}
	in("state", states)
	in("kind", kinds)
	if len(q.Severities) > 0 {
		var a []any
		for _, l := range q.Severities {
			a = append(a, int(l))
		}
		add(`severity IN (`+strings.TrimSuffix(strings.Repeat("?,", len(a)), ",")+`)`, a...)
	}
	if q.MinSeverity > event.Unknown {
		add(`severity >= ?`, int(q.MinSeverity))
	}
	if q.Detector != "" {
		add(`detector LIKE ? ESCAPE '\'`, globToLike(q.Detector))
	}
	if len(q.Nodes) > 0 {
		var ors []string
		var a []any
		for _, n := range q.Nodes {
			ors = append(ors, `node LIKE ? ESCAPE '\'`)
			a = append(a, globToLike(n))
		}
		add(`id IN (SELECT alert_id FROM alert_nodes WHERE `+strings.Join(ors, " OR ")+`)`, a...)
	}
	for k, v := range q.Labels {
		add(`json_extract(labels, ?) LIKE ? ESCAPE '\'`, "$."+k, globToLike(v))
	}
	if q.Incident != "" {
		add(`incident LIKE ? ESCAPE '\'`, globToLike(q.Incident)+"%") // an id or a prefix
	}
	if q.Review != "" {
		add(`review = ?`, q.Review)
	}
	if q.Text != "" {
		add(`rowid IN (SELECT rowid FROM alerts_fts WHERE alerts_fts MATCH ?)`, ftsQuery(q.Text))
	}
	stmt := `SELECT ` + alertCols + ` FROM alerts`
	if len(where) > 0 {
		stmt += ` WHERE ` + strings.Join(where, " AND ")
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	stmt += fmt.Sprintf(` ORDER BY last_seen DESC LIMIT %d`, limit)
	rows, err := s.db.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []event.Alert
	for rows.Next() {
		a, err := scanAlert(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ftsQuery quotes each word so user text like "xid 79" or "r12-n07" is
// searched literally rather than parsed as FTS5 syntax.
func ftsQuery(s string) string {
	var parts []string
	for _, w := range strings.Fields(s) {
		parts = append(parts, `"`+strings.ReplaceAll(w, `"`, `""`)+`"`)
	}
	return strings.Join(parts, " ")
}

var stateOps = map[event.State]string{
	event.Open: "reopened", event.Acked: "acked", event.Muted: "muted", event.Resolved: "resolved",
}

var stateActions = map[event.State]string{
	event.Open: "reopen", event.Acked: "ack", event.Muted: "mute", event.Resolved: "resolve",
}

func (s *SQLite) Transition(ctx context.Context, id string, to event.State, n event.Note) (event.Alert, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return event.Alert{}, err
	}
	defer tx.Rollback()
	id, err = resolveID(ctx, tx, id)
	if err != nil {
		return event.Alert{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE alerts SET state = ? WHERE id = ?`, to, id); err != nil {
		return event.Alert{}, err
	}
	if n.Action == "" {
		n.Action = stateActions[to]
	}
	if err := insertNote(ctx, tx, id, n, s.now()); err != nil {
		return event.Alert{}, err
	}
	if err := s.outbox(ctx, tx, id, stateOps[to]); err != nil {
		return event.Alert{}, err
	}
	a, err := getAlert(ctx, tx, id, false)
	if err != nil {
		return a, err
	}
	if err := tx.Commit(); err != nil {
		return a, err
	}
	s.signal()
	return a, nil
}

func insertNote(ctx context.Context, tx *sql.Tx, id string, n event.Note, now time.Time) error {
	if n.Time.IsZero() {
		n.Time = now
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO notes(alert_id, time, actor, action, text) VALUES (?, ?, ?, ?, ?)`,
		id, ms(n.Time), n.Actor, n.Action, n.Text)
	return err
}

func (s *SQLite) Label(ctx context.Context, id string, n event.Note) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, err = resolveID(ctx, tx, id)
	if err != nil {
		return err
	}
	n.Action = "label"
	if err := insertNote(ctx, tx, id, n, s.now()); err != nil {
		return err
	}
	if err := s.outbox(ctx, tx, id, "labelled"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.signal()
	return nil
}

var statColumns = map[string]string{
	"detector": "detector", "kind": "kind", "state": "state", "severity": "severity",
	"node": "n.node", "incident": "incident", "day": "date(last_seen/1000, 'unixepoch')", "hour": "strftime('%Y-%m-%d %H:00', last_seen/1000, 'unixepoch')",
}

// StatKeys lists the groupings Stats accepts.
func StatKeys() []string {
	var k []string
	for name := range statColumns {
		k = append(k, name)
	}
	slices.Sort(k)
	return k
}

func (s *SQLite) Stats(ctx context.Context, since time.Time, by []string) ([]StatRow, error) {
	if len(by) == 0 {
		by = []string{"detector"}
	}
	var cols []string
	join := ""
	for _, b := range by {
		c, ok := statColumns[b]
		if !ok {
			return nil, fmt.Errorf("can't group by %q (one of %s)", b, strings.Join(StatKeys(), ", "))
		}
		if b == "node" {
			join = ` JOIN alert_nodes n ON n.alert_id = alerts.id`
		}
		cols = append(cols, c)
	}
	stmt := `SELECT ` + strings.Join(cols, ", ") + `, count(DISTINCT alerts.id), sum(count) FROM alerts` + join +
		` WHERE last_seen >= ? GROUP BY ` + strings.Join(cols, ", ") + ` ORDER BY count(DISTINCT alerts.id) DESC LIMIT 500`
	rows, err := s.db.QueryContext(ctx, stmt, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StatRow
	for rows.Next() {
		vals := make([]any, len(by)+2)
		strs := make([]sql.NullString, len(by))
		for i := range by {
			vals[i] = &strs[i]
		}
		var r StatRow
		vals[len(by)], vals[len(by)+1] = &r.Count, &r.Hits
		if err := rows.Scan(vals...); err != nil {
			return nil, err
		}
		r.Keys = map[string]string{}
		for i, b := range by {
			v := strs[i].String
			if b == "severity" {
				var n int
				fmt.Sscan(v, &n)
				v = event.Level(n).String()
			}
			r.Keys[b] = v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLite) AddMute(ctx context.Context, m Mute) (Mute, error) {
	if m.Detector == "" && m.Node == "" && m.Kind == "" && m.Fingerprint == "" {
		return m, errors.New("a mute needs at least one of detector, node, kind or fingerprint")
	}
	if m.Created.IsZero() {
		m.Created = s.now()
	}
	if m.ID == "" {
		m.ID = NewID("m-", m.Created)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO mutes(id, created, until, actor, reason, detector, node, kind, fingerprint)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, m.ID, ms(m.Created), ms(m.Until), m.Actor, m.Reason, m.Detector, m.Node, m.Kind, m.Fingerprint)
	return m, err
}

func (s *SQLite) Mutes(ctx context.Context, includeExpired bool) ([]Mute, error) {
	stmt := `SELECT id, created, until, actor, reason, detector, node, kind, fingerprint FROM mutes`
	var args []any
	if !includeExpired {
		stmt += ` WHERE until > ?`
		args = append(args, ms(s.now()))
	}
	rows, err := s.db.QueryContext(ctx, stmt+` ORDER BY created`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mute
	for rows.Next() {
		var m Mute
		var c, u int64
		if err := rows.Scan(&m.ID, &c, &u, &m.Actor, &m.Reason, &m.Detector, &m.Node, &m.Kind, &m.Fingerprint); err != nil {
			return nil, err
		}
		m.Created, m.Until = fromMS(c), fromMS(u)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLite) DeleteMute(ctx context.Context, id string) error {
	r, err := s.db.ExecContext(ctx, `DELETE FROM mutes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return fmt.Errorf("mute %s: %w", id, ErrNotFound)
	}
	return nil
}

func (s *SQLite) OutboxAfter(ctx context.Context, seq int64, limit int) ([]event.OutboxEntry, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq, time, alert_id, op, doc FROM outbox WHERE seq > ? ORDER BY seq LIMIT ?`, seq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []event.OutboxEntry
	for rows.Next() {
		var e event.OutboxEntry
		var t int64
		var doc string
		if err := rows.Scan(&e.Seq, &t, &e.AlertID, &e.Op, &doc); err != nil {
			return nil, err
		}
		e.Time, e.Alert = fromMS(t), json.RawMessage(doc)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLite) Cursor(ctx context.Context, sink string) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, `SELECT seq FROM sink_cursors WHERE sink = ?`, sink).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

func (s *SQLite) SetCursor(ctx context.Context, sink string, seq int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sink_cursors(sink, seq, updated) VALUES (?, ?, ?)
		ON CONFLICT(sink) DO UPDATE SET seq = excluded.seq, updated = excluded.updated`, sink, seq, ms(s.now()))
	return err
}

func (s *SQLite) LastSeq(ctx context.Context) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(max(seq), 0) FROM outbox`).Scan(&seq)
	return seq, err
}

func (s *SQLite) Vacuum(ctx context.Context, r Retention, activeSinks []string) (VacuumResult, error) {
	var res VacuumResult
	now := s.now()
	exec := func(dst *int64, q string, args ...any) error {
		x, err := s.db.ExecContext(ctx, q, args...)
		if err != nil {
			return err
		}
		*dst, _ = x.RowsAffected()
		return nil
	}
	if r.Alerts > 0 {
		if err := exec(&res.Alerts, `DELETE FROM alerts WHERE last_seen < ?`, ms(now.Add(-r.Alerts))); err != nil {
			return res, err
		}
	}
	if r.Evidence > 0 {
		if err := exec(&res.Evidence, `DELETE FROM evidence WHERE time < ?`, ms(now.Add(-r.Evidence))); err != nil {
			return res, err
		}
	}
	// Outbox rows every active sink has delivered, and anything past the
	// outbox's own retention.
	minSeq := int64(-1)
	for _, sink := range activeSinks {
		c, err := s.Cursor(ctx, sink)
		if err != nil {
			return res, err
		}
		if minSeq < 0 || c < minSeq {
			minSeq = c
		}
	}
	if r.Outbox <= 0 {
		r.Outbox = 7 * 24 * time.Hour
	}
	keep := r.OutboxMin
	if keep <= 0 {
		keep = time.Hour
	}
	if err := exec(&res.Outbox, `DELETE FROM outbox WHERE (seq <= ? AND time < ?) OR time < ?`,
		minSeq, ms(now.Add(-keep)), ms(now.Add(-r.Outbox))); err != nil {
		return res, err
	}
	if err := exec(&res.Mutes, `DELETE FROM mutes WHERE until < ?`, ms(now.Add(-30*24*time.Hour))); err != nil {
		return res, err
	}
	return res, nil
}

var _ Store = (*SQLite)(nil)

func (s *SQLite) SetReview(ctx context.Context, id, review string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET review = ? WHERE id = ?`, review, id)
	return err
}

func (s *SQLite) AddShadow(ctx context.Context, id string, sv []event.ShadowVerdict) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var doc sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT verdict FROM alerts WHERE id = ?`, id).Scan(&doc); err != nil {
		return err
	}
	var v event.Verdict
	if doc.Valid {
		json.Unmarshal([]byte(doc.String), &v)
	}
	v.Shadow = append(v.Shadow, sv...)
	b, _ := json.Marshal(v)
	if _, err := tx.ExecContext(ctx, `UPDATE alerts SET verdict = ? WHERE id = ?`, string(b), id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) Similar(ctx context.Context, f event.Finding, exclude string, limit int) ([]event.Precedent, error) {
	if limit <= 0 {
		limit = 3
	}
	// Alerts an admin touched (a note) or closed, same fingerprint ranked
	// first, then the same detector.
	rows, err := s.db.QueryContext(ctx, `SELECT id, summary, last_seen, state, verdict,
		(SELECT group_concat(CASE WHEN action = 'label' THEN text END, '|') FROM notes WHERE alert_id = alerts.id),
		(SELECT text FROM notes WHERE alert_id = alerts.id AND text != '' ORDER BY time DESC LIMIT 1)
		FROM alerts
		WHERE id != ? AND (fingerprint = ? OR detector = ?)
		  AND (state IN ('resolved','muted','acked') OR EXISTS(SELECT 1 FROM notes WHERE alert_id = alerts.id))
		ORDER BY (fingerprint = ?) DESC, last_seen DESC LIMIT ?`,
		exclude, f.Fingerprint, f.Detector, f.Fingerprint, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []event.Precedent
	for rows.Next() {
		var p event.Precedent
		var seen int64
		var verdict, labels, note sql.NullString
		if err := rows.Scan(&p.ID, &p.Summary, &seen, &p.State, &verdict, &labels, &note); err != nil {
			return nil, err
		}
		p.Seen = fromMS(seen)
		if labels.String != "" {
			for _, l := range strings.Split(labels.String, "|") {
				// A label note's text is "LABEL" or "LABEL: comment".
				name, _, _ := strings.Cut(l, ":")
				if name = strings.TrimSpace(name); name != "" && !slices.Contains(p.Labels, name) {
					p.Labels = append(p.Labels, name)
				}
			}
		}
		p.Note = note.String
		if verdict.Valid {
			var v event.Verdict
			if json.Unmarshal([]byte(verdict.String), &v) == nil && v.Model != "" {
				p.FalsePositive = &v.FalsePositive
			}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLite) Incidents(ctx context.Context, since time.Time, minAlerts int) ([]Incident, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT incident, min(first_seen), max(last_seen), count(*),
		sum(state IN ('open','acked')), max(severity), group_concat(DISTINCT kind), group_concat(DISTINCT detector),
		(SELECT summary FROM alerts a2 WHERE a2.incident = alerts.incident ORDER BY first_seen LIMIT 1),
		(SELECT count(DISTINCT node) FROM alert_nodes JOIN alerts a3 ON a3.id = alert_nodes.alert_id WHERE a3.incident = alerts.incident)
		FROM alerts WHERE last_seen >= ? AND incident != ''
		GROUP BY incident HAVING count(*) >= ? ORDER BY max(last_seen) DESC LIMIT 500`, ms(since), max(minAlerts, 1))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Incident{}
	for rows.Next() {
		var in Incident
		var first, last int64
		var sev int
		var kinds, dets string
		if err := rows.Scan(&in.ID, &first, &last, &in.Alerts, &in.Open, &sev, &kinds, &dets, &in.Summary, &in.Nodes); err != nil {
			return nil, err
		}
		in.First, in.Last, in.Severity = fromMS(first), fromMS(last), event.Level(sev)
		in.Kinds, in.Detectors = strings.Split(kinds, ","), strings.Split(dets, ",")
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *SQLite) Outcomes(ctx context.Context, since time.Time) ([]Outcome, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, state, detector, verdict,
		(SELECT group_concat(CASE WHEN action = 'label' THEN 'label:' || text ELSE action END, char(31)) FROM notes WHERE alert_id = alerts.id)
		FROM alerts WHERE last_seen >= ? AND verdict IS NOT NULL ORDER BY last_seen`, ms(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Outcome
	for rows.Next() {
		var o Outcome
		var verdict string
		var actions sql.NullString
		if err := rows.Scan(&o.ID, &o.Kind, &o.State, &o.Detector, &verdict, &actions); err != nil {
			return nil, err
		}
		var v event.Verdict
		if json.Unmarshal([]byte(verdict), &v) != nil {
			continue
		}
		o.Verdict = &v
		if actions.String != "" {
			o.Actions = strings.Split(actions.String, "\x1f")
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
