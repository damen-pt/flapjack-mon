package learn

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/sqlitedb"
)

// The baselines have their own file beside alerts.db: they can be copied or
// thrown away on their own, and an older flapmon still opens the alerts.
var migrations = []string{
	`
CREATE TABLE classes (
  class   TEXT PRIMARY KEY,
  frozen  INTEGER NOT NULL DEFAULT 0,
  notes   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE boots (
  id      TEXT PRIMARY KEY,
  class   TEXT NOT NULL,
  node    TEXT NOT NULL,
  started INTEGER NOT NULL,
  ended   INTEGER NOT NULL,
  state   TEXT NOT NULL,             -- complete | cut | unfinished
  learned INTEGER NOT NULL,          -- part of the baseline
  startup REAL NOT NULL DEFAULT 0,   -- seconds
  lines   INTEGER NOT NULL DEFAULT 0,
  held    INTEGER NOT NULL DEFAULT 0,
  items   TEXT NOT NULL,             -- {item: lines}
  report  TEXT NOT NULL
);
CREATE INDEX boots_class ON boots(class, learned, id);
CREATE TABLE items (
  class     TEXT NOT NULL,
  id        TEXT NOT NULL,
  app       TEXT NOT NULL DEFAULT '',
  text      TEXT NOT NULL DEFAULT '',
  severity  TEXT NOT NULL DEFAULT '', -- the worst it was logged at
  last_seen INTEGER NOT NULL DEFAULT 0,
  mark      TEXT NOT NULL DEFAULT '', -- '' | expected | required | watch
  note      TEXT NOT NULL DEFAULT '',
  marked_by TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (class, id)
);
`,
}

// ErrNotFound is returned for unknown classes, items and boots.
var ErrNotFound = errors.New("not found")

// Store keeps boots and what the admins say about them. The daemon adds
// boots; the CLI changes the rest, beside it.
type Store struct {
	db      *sql.DB
	version int64
}

func OpenStore(file string, readOnly bool) (*Store, error) {
	db, err := sqlitedb.Open(file, readOnly, migrations)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	s.Changed()
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Changed reports whether another process has written since the last call.
func (s *Store) Changed() bool {
	var v int64
	if err := s.db.QueryRow(`PRAGMA data_version`).Scan(&v); err != nil {
		return true
	}
	changed := v != s.version
	s.version = v
	return changed
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ItemInfo describes an item a boot logged.
type ItemInfo struct {
	ID, App, Text, Severity string
	Seen                    time.Time
}

// AddBoot stores a boot and drops the class's boots past history, counting
// those in the baseline and those not separately.
func (s *Store) AddBoot(b Boot, infos []ItemInfo, history int) error {
	items, _ := json.Marshal(b.Items)
	report, _ := json.Marshal(b.Report)
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO classes(class) VALUES (?) ON CONFLICT DO NOTHING`, b.Class); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO boots(id, class, node, started, ended, state, learned, startup, lines, held, items, report)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, b.ID, b.Class, b.Node, b.Start.UnixMilli(), b.End.UnixMilli(), b.State, b.Learned,
			b.Startup, b.Lines, b.Held, string(items), string(report)); err != nil {
			return err
		}
		for _, it := range infos {
			var old string
			err := tx.QueryRow(`SELECT severity FROM items WHERE class = ? AND id = ?`, b.Class, it.ID).Scan(&old)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if old != "" && event.SeverityRank(old) < event.SeverityRank(it.Severity) {
				it.Severity = old
			}
			if _, err := tx.Exec(`INSERT INTO items(class, id, app, text, severity, last_seen) VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT DO UPDATE SET app = excluded.app, text = excluded.text, severity = excluded.severity,
				last_seen = max(last_seen, excluded.last_seen)`, b.Class, it.ID, it.App, it.Text, it.Severity, it.Seen.UnixMilli()); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`DELETE FROM boots WHERE class = ? AND learned = ? AND id NOT IN
			(SELECT id FROM boots WHERE class = ? AND learned = ? ORDER BY id DESC LIMIT ?)`, b.Class, b.Learned, b.Class, b.Learned, history)
		if err != nil {
			return err
		}
		// Items no kept boot has and nobody marked.
		_, err = tx.Exec(`DELETE FROM items WHERE class = ? AND mark = '' AND note = '' AND id NOT IN
			(SELECT j.key FROM boots, json_each(boots.items) j WHERE boots.class = ?)`, b.Class, b.Class)
		return err
	})
}

// Classes lists the classes with a baseline.
func (s *Store) Classes() ([]string, error) {
	rows, err := s.db.Query(`SELECT class FROM classes ORDER BY class`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Known returns ErrNotFound, naming the classes there are, when class has
// no baseline.
func (s *Store) Known(class string) error {
	all, err := s.Classes()
	if err != nil || slices.Contains(all, class) {
		return err
	}
	if len(all) == 0 {
		return fmt.Errorf("class %q: %w (nothing learned yet)", class, ErrNotFound)
	}
	return fmt.Errorf("class %q: %w (there are %s)", class, ErrNotFound, strings.Join(all, ", "))
}

// Profile works out a class's baseline. A class never seen has an empty one.
func (s *Store) Profile(class string, cfg Config) (*Profile, error) {
	p := &Profile{Class: class}
	err := s.db.QueryRow(`SELECT frozen, notes FROM classes WHERE class = ?`, class).Scan(&p.Frozen, &p.Notes)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	boots, err := s.boots(`WHERE class = ? AND learned = 1 ORDER BY id DESC LIMIT ?`, class, cfg.History)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT id, app, text, severity, last_seen, mark, note, marked_by FROM items WHERE class = ?`, class)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []*Item
	for rows.Next() {
		it := &Item{}
		var last int64
		if err := rows.Scan(&it.ID, &it.App, &it.Text, &it.Severity, &last, &it.Mark, &it.Note, &it.By); err != nil {
			return nil, err
		}
		if last > 0 {
			it.LastSeen = time.UnixMilli(last).UTC()
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	build(p, boots, items, cfg)
	return p, nil
}

func (s *Store) boots(where string, args ...any) ([]Boot, error) {
	rows, err := s.db.Query(`SELECT id, class, node, started, ended, state, learned, startup, lines, held, items, report FROM boots `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Boot
	for rows.Next() {
		var b Boot
		var start, end int64
		var items, report string
		if err := rows.Scan(&b.ID, &b.Class, &b.Node, &start, &end, &b.State, &b.Learned, &b.Startup, &b.Lines, &b.Held, &items, &report); err != nil {
			return nil, err
		}
		b.Start, b.End = time.UnixMilli(start).UTC(), time.UnixMilli(end).UTC()
		if err := json.Unmarshal([]byte(items), &b.Items); err != nil {
			return nil, fmt.Errorf("boot %s: %w", b.ID, err)
		}
		if err := json.Unmarshal([]byte(report), &b.Report); err != nil {
			return nil, fmt.Errorf("boot %s: %w", b.ID, err)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Boots lists boots, newest first. class and node are globs; "" is any.
func (s *Store) Boots(class, node string, limit int) ([]Boot, error) {
	glob := func(g string) string {
		if g == "" {
			return "*"
		}
		return g
	}
	return s.boots(`WHERE class GLOB ? AND node GLOB ? ORDER BY id DESC LIMIT ?`, glob(class), glob(node), limit)
}

// Boot finds one boot by id or unique prefix.
func (s *Store) Boot(id string) (Boot, error) {
	bs, err := s.boots(`WHERE substr(id, 1, length(?)) = ? ORDER BY id LIMIT 2`, id, id)
	switch {
	case err != nil:
		return Boot{}, err
	case len(bs) == 0 || id == "":
		return Boot{}, fmt.Errorf("boot %q: %w", id, ErrNotFound)
	case len(bs) > 1 && bs[0].ID != id:
		return Boot{}, fmt.Errorf("boot %q matches several; give more of it", id)
	}
	return bs[0], nil
}

// SetLearned takes a boot out of its baseline or puts it in.
func (s *Store) SetLearned(id string, learned bool) (Boot, error) {
	b, err := s.Boot(id)
	if err != nil {
		return b, err
	}
	b.Learned = learned
	_, err = s.db.Exec(`UPDATE boots SET learned = ? WHERE id = ?`, learned, b.ID)
	return b, err
}

// SetFrozen stops or resumes learning from new boots.
func (s *Store) SetFrozen(class string, frozen bool) error {
	if err := s.Known(class); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE classes SET frozen = ? WHERE class = ?`, frozen, class)
	return err
}

// SetNotes replaces a class's notes; the class may be new.
func (s *Store) SetNotes(class, notes string) error {
	_, err := s.db.Exec(`INSERT INTO classes(class, notes) VALUES (?, ?) ON CONFLICT DO UPDATE SET notes = excluded.notes`, class, notes)
	return err
}

// Match resolves what an admin typed to item ids: an id, a unique prefix
// or a glob ("unit:*:start-failed").
func (p *Profile) Match(arg string) ([]string, error) {
	if p.item(arg) != nil {
		return []string{arg}, nil
	}
	var prefix, glob []string
	for _, it := range p.Items {
		if strings.HasPrefix(it.ID, arg) {
			prefix = append(prefix, it.ID)
		}
		if ok, err := path.Match(arg, it.ID); err != nil {
			return nil, fmt.Errorf("item %q: %w", arg, err)
		} else if ok {
			glob = append(glob, it.ID)
		}
	}
	switch {
	case arg == "":
		return nil, fmt.Errorf("empty item")
	case strings.ContainsAny(arg, "*?[") && len(glob) > 0:
		return glob, nil
	case len(prefix) == 1:
		return prefix, nil
	case len(prefix) > 1:
		return nil, fmt.Errorf("item %q matches %d items (%s, …); give more of it, or a glob to mean all", arg, len(prefix), prefix[0])
	}
	return nil, fmt.Errorf("item %q: %w in class %s (flapmon learn show %s --all lists them)", arg, ErrNotFound, p.Class, p.Class)
}

// Edit is an admin's change to one item.
type Edit struct {
	ID, Mark, Note string
	Forget         bool // drop it from every boot; the mark and note go too
}

// Change applies edits, and the class's settings when given, as one.
func (s *Store) Change(class string, edits []Edit, notes *string, frozen *bool, by string) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO classes(class) VALUES (?) ON CONFLICT DO NOTHING`, class); err != nil {
			return err
		}
		if notes != nil {
			if _, err := tx.Exec(`UPDATE classes SET notes = ? WHERE class = ?`, *notes, class); err != nil {
				return err
			}
		}
		if frozen != nil {
			if _, err := tx.Exec(`UPDATE classes SET frozen = ? WHERE class = ?`, *frozen, class); err != nil {
				return err
			}
		}
		var forget []string
		for _, e := range edits {
			if e.Forget {
				forget = append(forget, e.ID)
				if _, err := tx.Exec(`DELETE FROM items WHERE class = ? AND id = ?`, class, e.ID); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.Exec(`INSERT INTO items(class, id, text, mark, note, marked_by) VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT DO UPDATE SET mark = excluded.mark, note = excluded.note, marked_by = excluded.marked_by`,
				class, e.ID, e.ID, e.Mark, e.Note, by); err != nil {
				return err
			}
		}
		return forgetItems(tx, class, forget)
	})
}

func forgetItems(tx *sql.Tx, class string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(`SELECT id, items FROM boots WHERE class = ?`, class)
	if err != nil {
		return err
	}
	changed := map[string]string{}
	for rows.Next() {
		var id, doc string
		if err := rows.Scan(&id, &doc); err != nil {
			rows.Close()
			return err
		}
		var items map[string]int
		if err := json.Unmarshal([]byte(doc), &items); err != nil {
			rows.Close()
			return err
		}
		n := len(items)
		for _, x := range ids {
			delete(items, x)
		}
		if len(items) != n {
			b, _ := json.Marshal(items)
			changed[id] = string(b)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, doc := range changed {
		if _, err := tx.Exec(`UPDATE boots SET items = ? WHERE id = ?`, doc, id); err != nil {
			return err
		}
	}
	return nil
}

// Reset forgets every boot of a class. Marks and notes stay: they were
// written, not learned.
func (s *Store) Reset(class string) error {
	if err := s.Known(class); err != nil {
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM boots WHERE class = ?`, class); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM items WHERE class = ? AND mark = '' AND note = ''`, class)
		return err
	})
}
