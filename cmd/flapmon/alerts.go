package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

// dbFlags adds --db and --config; openStore resolves them: --db, then
// FLAPMON_DB, then the config's alerts.db.
type dbFlags struct {
	db, config *string
}

func addDBFlags(fs *flag.FlagSet) dbFlags {
	return dbFlags{
		db:     fs.String("db", os.Getenv("FLAPMON_DB"), "alert database (env FLAPMON_DB; default from the config)"),
		config: configFlag(fs),
	}
}

func (d dbFlags) path() (string, error) {
	if *d.db != "" {
		return *d.db, nil
	}
	cfg, err := loadConfig(*d.config)
	if err != nil {
		return "", err
	}
	return cfg.Alerts.DB, nil
}

// open opens the database: read-only for queries, read-write for changes.
// SQLite's WAL mode lets this run alongside the daemon.
func (d dbFlags) open(write bool) (alertstore.Store, error) {
	p, err := d.path()
	if err != nil {
		return nil, err
	}
	s, err := alertstore.Open(p, alertstore.Options{ReadOnly: !write})
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no alert database at %s yet (has the daemon run? use --db to pick another)", p)
	}
	return s, err
}

func actor() string {
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

// parseSince accepts a duration back from now ("8h", "7d") or a timestamp.
func parseSince(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if d, err := units.ParseDuration(s); err == nil {
		return time.Now().Add(-d), nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("--since %q: want a duration (8h, 7d) or a time (2026-12-13, 2026-12-13T08:00)", s)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type queryFlags struct {
	since, until, state, kind, severity, minSev, node, rack, class, detector, incident, job *string
	all                                                                                     *bool
	limit                                                                                   *int
}

func addQueryFlags(fs *flag.FlagSet) queryFlags {
	return queryFlags{
		since:    fs.String("since", "", "only alerts seen since (8h, 7d, 2026-12-13)"),
		until:    fs.String("until", "", "only alerts first seen before"),
		state:    fs.String("state", "", "states, comma-separated: open, acked, muted, resolved (default open,acked)"),
		all:      fs.Bool("all", false, "all states"),
		kind:     fs.String("kind", "", "kinds: anomaly, config, security"),
		severity: fs.String("severity", "", "severities, comma-separated: low, medium, high, critical"),
		minSev:   fs.String("min-severity", "", "at least this severe"),
		node:     fs.String("node", "", "node names or globs, comma-separated (r12n07, 'r12n*')"),
		rack:     fs.String("rack", "", "rack label (glob)"),
		class:    fs.String("class", "", "class label (glob)"),
		detector: fs.String("detector", "", "detector glob ('rule:ssh.*', 'template.*')"),
		incident: fs.String("incident", "", "one incident's alerts (id or prefix; all states unless --state)"),
		job:      fs.String("job", "", "Slurm job id label"),
		limit:    fs.Int("limit", 100, "maximum alerts"),
	}
}

func (f queryFlags) query() (alertstore.Query, error) {
	var q alertstore.Query
	var err error
	if q.Since, err = parseSince(*f.since); err != nil {
		return q, err
	}
	if *f.until != "" {
		if q.Until, err = parseSince(*f.until); err != nil {
			return q, err
		}
	}
	states := splitList(*f.state)
	if len(states) == 0 && !*f.all && *f.incident == "" {
		states = []string{"open", "acked"}
	}
	for _, s := range states {
		st, err := event.ParseState(s)
		if err != nil {
			return q, err
		}
		q.States = append(q.States, st)
	}
	for _, k := range splitList(*f.kind) {
		q.Kinds = append(q.Kinds, event.Kind(k))
	}
	for _, s := range splitList(*f.severity) {
		l, err := event.ParseLevel(s)
		if err != nil {
			return q, err
		}
		q.Severities = append(q.Severities, l)
	}
	if *f.minSev != "" {
		if q.MinSeverity, err = event.ParseLevel(*f.minSev); err != nil {
			return q, err
		}
	}
	q.Nodes = splitList(*f.node)
	q.Detector = *f.detector
	q.Incident = *f.incident
	if *f.rack != "" || *f.class != "" || *f.job != "" {
		q.Labels = map[string]string{}
		if *f.job != "" {
			q.Labels["job"] = *f.job
		}
		if *f.rack != "" {
			q.Labels["rack"] = *f.rack
		}
		if *f.class != "" {
			q.Labels["class"] = *f.class
		}
	}
	q.Limit = *f.limit
	return q, nil
}

func cmdAlertsList(args []string) error {
	fs := flags("alerts", "[filters]")
	db := addDBFlags(fs)
	qf := addQueryFlags(fs)
	out := outputFlag(fs)
	rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("unknown alerts subcommand %q (see flapmon --help)", rest[0])
	}
	q, err := qf.query()
	if err != nil {
		return err
	}
	s, err := db.open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	alerts, err := s.Query(context.Background(), q)
	if err != nil {
		return err
	}
	return printAlerts(alerts, *out)
}

func cmdAlertsSearch(args []string) error {
	fs := flags("alerts search", "TEXT [filters]")
	db := addDBFlags(fs)
	qf := addQueryFlags(fs)
	out := outputFlag(fs)
	words, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(words) == 0 {
		fs.Usage()
		return flag.ErrHelp
	}
	q, err := qf.query()
	if err != nil {
		return err
	}
	if *qf.state == "" {
		q.States = nil // search everything unless asked
	}
	q.Text = strings.Join(words, " ")
	s, err := db.open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	alerts, err := s.Query(context.Background(), q)
	if err != nil {
		return err
	}
	return printAlerts(alerts, *out)
}

func cmdAlertsShow(args []string) error {
	fs := flags("alerts show", "ID")
	db := addDBFlags(fs)
	out := outputFlag(fs)
	ids, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(ids) != 1 {
		fs.Usage()
		return flag.ErrHelp
	}
	s, err := db.open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	a, err := s.Get(context.Background(), ids[0])
	if err != nil {
		return err
	}
	if format(*out) != "table" {
		return writeJSON(a, *out)
	}
	showAlert(a)
	return nil
}

func transition(name string, to event.State) func([]string) error {
	return func(args []string) error {
		fs := flags("alerts "+name, "ID... [-m TEXT]")
		db := addDBFlags(fs)
		msg := fs.String("m", "", "note to record with the change")
		ids, err := parse(fs, args)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			fs.Usage()
			return flag.ErrHelp
		}
		s, err := db.open(true)
		if err != nil {
			return err
		}
		defer s.Close()
		for _, id := range ids {
			a, err := s.Transition(context.Background(), id, to, event.Note{Actor: actor(), Text: *msg})
			if err != nil {
				return err
			}
			fmt.Printf("%s %s: %s\n", a.ID, a.State, clip(a.Summary, 100))
		}
		return nil
	}
}

var (
	cmdAlertsAck     = transition("ack", event.Acked)
	cmdAlertsResolve = transition("resolve", event.Resolved)
	cmdAlertsReopen  = transition("reopen", event.Open)
)

func cmdAlertsLabel(args []string) error {
	fs := flags("alerts label", "ID LABEL [-m TEXT]   (labels: real, false-positive, expected, duplicate, or your own)")
	db := addDBFlags(fs)
	msg := fs.String("m", "", "why")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		fs.Usage()
		return flag.ErrHelp
	}
	s, err := db.open(true)
	if err != nil {
		return err
	}
	defer s.Close()
	text := pos[1]
	if *msg != "" {
		text += ": " + *msg
	}
	if err := s.Label(context.Background(), pos[0], event.Note{Actor: actor(), Text: text}); err != nil {
		return err
	}
	fmt.Printf("%s labelled %s\n", pos[0], pos[1])
	return nil
}

func cmdAlertsMute(args []string) error {
	fs := flags("alerts mute", "(ID | --detector GLOB --node GLOB --kind KIND --fingerprint GLOB) [--for DURATION] [-m REASON]")
	db := addDBFlags(fs)
	det := fs.String("detector", "", "detector glob")
	node := fs.String("node", "", "node glob: mute when any of the finding's nodes match")
	kind := fs.String("kind", "", "kind")
	fp := fs.String("fingerprint", "", "fingerprint glob")
	dur := fs.String("for", "24h", "how long")
	msg := fs.String("m", "", "reason")
	ids, err := parse(fs, args)
	if err != nil {
		return err
	}
	d, err := units.ParseDuration(*dur)
	if err != nil {
		return err
	}
	s, err := db.open(true)
	if err != nil {
		return err
	}
	defer s.Close()
	ctx := context.Background()
	m := alertstore.Mute{Until: time.Now().Add(d), Actor: actor(), Reason: *msg, Detector: *det, Node: *node, Kind: *kind, Fingerprint: *fp}
	if len(ids) > 1 {
		return errors.New("mute one alert at a time, or use the match flags")
	}
	if len(ids) == 1 {
		a, err := s.Get(ctx, ids[0])
		if err != nil {
			return err
		}
		m.Fingerprint = a.Fingerprint
		if _, err := s.Transition(ctx, a.ID, event.Muted, event.Note{Actor: m.Actor, Text: strings.TrimSpace("for " + d.String() + " " + *msg)}); err != nil {
			return err
		}
	}
	m, err = s.AddMute(ctx, m)
	if err != nil {
		return err
	}
	fmt.Printf("%s: muted until %s\n", m.ID, m.Until.Local().Format("2006-01-02 15:04"))
	return nil
}

func cmdAlertsMutes(args []string) error {
	fs := flags("alerts mutes", "[--all]")
	db := addDBFlags(fs)
	all := fs.Bool("all", false, "include expired mutes")
	out := outputFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	s, err := db.open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	mutes, err := s.Mutes(context.Background(), *all)
	if err != nil {
		return err
	}
	if format(*out) != "table" {
		return writeJSON(mutes, *out)
	}
	t := newTable("ID", "UNTIL", "MATCH", "BY", "REASON")
	for _, m := range mutes {
		var match []string
		for k, v := range map[string]string{"detector": m.Detector, "node": m.Node, "kind": m.Kind, "fingerprint": m.Fingerprint} {
			if v != "" {
				match = append(match, k+"="+v)
			}
		}
		until := m.Until.Local().Format("2006-01-02 15:04")
		if !m.Active(time.Now()) {
			until += " (expired)"
		}
		t.row(m.ID, until, strings.Join(sortStrings(match), " "), m.Actor, m.Reason)
	}
	t.flush()
	return nil
}

func cmdAlertsUnmute(args []string) error {
	fs := flags("alerts unmute", "MUTE_ID")
	db := addDBFlags(fs)
	ids, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		fs.Usage()
		return flag.ErrHelp
	}
	s, err := db.open(true)
	if err != nil {
		return err
	}
	defer s.Close()
	for _, id := range ids {
		if err := s.DeleteMute(context.Background(), id); err != nil {
			return err
		}
		fmt.Println(id, "removed")
	}
	return nil
}

func cmdAlertsStats(args []string) error {
	fs := flags("alerts stats", "[--since 7d] [--by detector,node]")
	db := addDBFlags(fs)
	since := fs.String("since", "7d", "window")
	by := fs.String("by", "detector", "group by, comma-separated: "+strings.Join(alertstore.StatKeys(), ", "))
	out := outputFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	t0, err := parseSince(*since)
	if err != nil {
		return err
	}
	s, err := db.open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	keys := splitList(*by)
	rows, err := s.Stats(context.Background(), t0, keys)
	if err != nil {
		return err
	}
	if format(*out) != "table" {
		return writeJSON(rows, *out)
	}
	var head []string
	for _, k := range keys {
		head = append(head, strings.ToUpper(k))
	}
	t := newTable(append(head, "ALERTS", "OCCURRENCES")...)
	for _, r := range rows {
		var cells []string
		for _, k := range keys {
			cells = append(cells, r.Keys[k])
		}
		t.row(append(cells, fmt.Sprint(r.Count), fmt.Sprint(r.Hits))...)
	}
	t.flush()
	return nil
}

func cmdAlertsExport(args []string) error {
	fs := flags("alerts export", "[--since 30d] [filters]")
	db := addDBFlags(fs)
	qf := addQueryFlags(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	q, err := qf.query()
	if err != nil {
		return err
	}
	if *qf.state == "" {
		q.States = nil
	}
	if *qf.limit == 100 {
		q.Limit = 1 << 30
	}
	s, err := db.open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	alerts, err := s.Query(context.Background(), q)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	for _, a := range alerts {
		full, err := s.Get(context.Background(), a.ID)
		if err != nil {
			return err
		}
		if err := enc.Encode(full); err != nil {
			return err
		}
	}
	return nil
}

func cmdAlertsTail(args []string) error {
	fs := flags("alerts tail", "[--from-start]")
	db := addDBFlags(fs)
	fromStart := fs.Bool("from-start", false, "print everything still in the outbox first")
	out := outputFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	s, err := db.open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var seq int64
	if !*fromStart {
		if seq, err = s.LastSeq(ctx); err != nil {
			return err
		}
	}
	f := format(*out)
	for {
		entries, err := s.OutboxAfter(ctx, seq, 500)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for _, e := range entries {
			seq = e.Seq
			if f != "table" {
				b, _ := json.Marshal(e)
				fmt.Println(string(b))
				continue
			}
			var a event.Alert
			json.Unmarshal(e.Alert, &a)
			fmt.Printf("%s %-8s %s %-8s %-8s %s %s\n", e.Time.Local().Format("15:04:05"), e.Op, shortID(a.ID),
				sevColor(a.Severity), a.Kind, nodesCell(a.Nodes, 3), clip(a.Summary, 120))
		}
		if len(entries) > 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}
