// Package activity namespaces events by who and what they belong to, and
// keeps a timeline of each.
//
// Every event is tagged, where Linux says so, with:
//
//	activity.actor    the login user: auditd's auid, journald's _AUDIT_LOGINUID,
//	                  or the user a login, sudo or Slurm line names. The login
//	                  uid survives su and sudo, so root's commands still say alice.
//	activity.session  node:id of a login session (logind's session id, which is
//	                  also the audit session: journald _AUDIT_SESSION, audit ses)
//	activity.job      a Slurm job id (slurmd/slurmctld/slurmstepd lines, or the
//	                  job's cgroup in journald _SYSTEMD_CGROUP)
//
// A session or job is hot while it is open: the tracker counts its events,
// apps, message types, severities and privilege changes. When it ends (logind
// removes the session, Slurm completes the job) or goes quiet for the idle
// timeout, it is sealed into one Summary and forgotten. Summaries are what
// goes to cold storage: one row per session or job instead of every line.
package activity

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/match"
	"github.com/damen-pt/flapmon/internal/units"
)

// Field names set on events.
const (
	FieldActor   = "activity.actor"
	FieldSession = "activity.session"
	FieldJob     = "activity.job"
)

type Config struct {
	Disabled  bool           `json:"disabled,omitempty"`
	Idle      units.Duration `json:"idle,omitempty"`        // seal a session, or a job not seen starting, quiet this long (default 30m)
	JobIdle   units.Duration `json:"job_idle,omitempty"`    // seal a started job quiet this long (default 2h): Slurm doesn't log every end
	Grace     units.Duration `json:"grace,omitempty"`       // wait after an end for lines still on their way (default 30s)
	MaxHot    int            `json:"max_hot,omitempty"`     // open sessions and jobs tracked (default 100000)
	MaxJobAge units.Duration `json:"max_job_age,omitempty"` // seal a job open this long without an end (default 7d)
}

func (c *Config) defaults() {
	if c.Idle <= 0 {
		c.Idle = units.Duration(30 * time.Minute)
	}
	if c.JobIdle <= 0 {
		c.JobIdle = units.Duration(2 * time.Hour)
	}
	if c.Grace <= 0 {
		c.Grace = units.Duration(30 * time.Second)
	}
	if c.MaxHot <= 0 {
		c.MaxHot = 100000
	}
	if c.MaxJobAge <= 0 {
		c.MaxJobAge = units.Duration(7 * 24 * time.Hour)
	}
}

// Summary is a sealed session or job.
type Summary struct {
	Kind      string         `json:"kind"` // session | job
	Key       string         `json:"key"`  // r01n05:12 or 4711
	Actor     string         `json:"actor,omitempty"`
	UID       string         `json:"uid,omitempty"`
	Nodes     []string       `json:"nodes"`
	Start     time.Time      `json:"start"`
	End       time.Time      `json:"end"`
	Seconds   float64        `json:"seconds"`
	State     string         `json:"state"` // closed | cancelled | timeout | rejected | idle | aged | shutdown
	ExitCode  string         `json:"exit_code,omitempty"`
	From      string         `json:"from,omitempty"` // a login's source address
	Events    int64          `json:"events"`
	Apps      map[string]int `json:"apps,omitempty"`
	Severity  map[string]int `json:"severity,omitempty"`
	Templates int            `json:"templates"`          // distinct message types
	Privilege int            `json:"privilege"`          // sudo, su and auid≠uid lines
	Commands  []string       `json:"commands,omitempty"` // sudo commands and audited executables, first 20
	Rules     map[string]int `json:"rules,omitempty"`    // rule matches, by rule
	Partition string         `json:"partition,omitempty"`
}

// hot is an open session or job.
type hot struct {
	Summary
	templates map[string]bool
	open      bool      // seen its start (not only its lines)
	closing   time.Time // its end was logged; sealed after the grace period
	endState  string
	kept      bool // in the hot set (false: over max_hot, or already sealed)
}

// Tracker tags events and keeps the hot set. Safe for concurrent use.
//
// Lines of one session or job come from several nodes, so on several Kafka
// partitions, and arrive out of order across them: slurmd's "Launching batch
// job 3" can land after slurmctld's "_job_complete: JobId=3". So an end
// starts a grace period (a watermark) and the summary is sealed after it;
// a line for something already sealed is tagged and counted as late, but
// doesn't reopen it.
type Tracker struct {
	cfg                   Config
	mu                    sync.Mutex
	hot                   map[string]*hot      // kind|key
	sealedAt              map[string]time.Time // kind|key → sealed, for an hour
	uids                  map[string]string    // node|uid → user, learned from login and pam lines
	sealed, dropped, late int64
	lastPrune             time.Time
	lineLate              bool // the line being applied belongs to something sealed
	// sshd logs "Accepted … from ADDR" before the login session exists, so
	// that line has no session id; its process's later lines do.
	logins map[string]pendingLogin // node|sshd pid
}

type pendingLogin struct {
	from string
	at   time.Time
}

func New(cfg Config) *Tracker {
	cfg.defaults()
	return &Tracker{cfg: cfg, hot: map[string]*hot{}, sealedAt: map[string]time.Time{}, uids: map[string]string{},
		logins: map[string]pendingLogin{}}
}

var (
	logindNew     = match.MustCompile(`^New session (?P<id>\S+) of user (?P<user>[^\s.]+)\.?$`)
	logindRemoved = match.MustCompile(`^Removed session (?P<id>\S+)\.$`)
	sshAccepted   = match.MustCompile(`^Accepted \S+ for (?P<user>\S+) from (?P<from>\S+) port`)
	pamOpened     = match.MustCompile(`session opened for user (?P<user>[^\s(]+)\(uid=(?P<uid>\d+)\)`)
	sudoCmd       = match.MustCompile(`^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$`)
	suLine        = match.MustCompile(`^\(to (?P<target>\S+)\) (?P<user>\S+) on `)

	jobStart  = match.MustCompile(`(?:Launching batch job (?P<a>\d+) for UID (?P<uid>\d+)|launch task (?:StepId=)?(?P<b>\d+)\.\S+ request from UID:? ?(?P<uid2>\d+)|sched: Allocate JobId=(?P<c>\d+)(?:_\d+\(\d+\))? NodeList=(?P<nodes>\S+))`)
	jobSubmit = match.MustCompile(`_slurm_rpc_submit_batch_job: JobId=(?P<id>\d+)(?:.*?uid (?P<uid>\d+))?`)
	jobUser   = match.MustCompile(`JobId=(?P<id>\d+)\b.*?\b(?:UserId|user|User)=(?P<user>[\w.-]+)(?:\((?P<uid>\d+)\))?`)
	jobDone   = match.MustCompile(`_?job_complete: JobId=(?P<id>\d+) (?:WEXITSTATUS (?P<rc>-?\d+)|WTERMSIG (?P<sig>\d+)|done)`)
	// Ends Slurm logs other than a completion. At the default log level a
	// cancelled job logs only the kill request, and a time limit nothing.
	jobKill     = match.MustCompile(`REQUEST_KILL_JOB JobId=(?P<id>\d+)`)
	jobTimeout  = match.MustCompile(`Time limit exhausted for JobId=(?P<id>\d+)`)
	jobRejected = match.MustCompile(`No nodes satisfy JobId=(?P<id>\d+) requirements`)
	// slurmstepd lines start "[4711.batch]", after "slurmstepd: " when it
	// names itself.
	jobStepLine = match.MustCompile(`(?:^|: )\[(?P<id>\d+)\.(?:batch|extern|interactive|\d+)\]`)
	jobStepDone = match.MustCompile(`(?:^|: )\[(?P<id>\d+)\.extern\] done with job`)
	jobCgroup   = match.MustCompile(`/job_(?P<id>\d+)(?:/|$)`)
)

// Apply tags e and updates the hot set. Call it after enrichment and mining,
// before the detectors, so rules and sequences can use the tags. Ends are
// sealed by Tick, after the grace period.
func (t *Tracker) Apply(e *event.Event) {
	if e.Node == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := e.Received
	t.lineLate = false
	defer func() {
		if t.lineLate {
			t.late++
		}
	}()

	// Learn a name before naming this line's actor: a session's first line
	// is often the PAM line that names its user.
	if f, ok := pamOpened.Fields(e.Message); ok {
		t.learnUID(e.Node, f["uid"], f["user"])
	}
	actor, uid := t.actor(e)
	session := ""
	if id := sessionID(e); id != "" {
		session = e.Node + ":" + id
	}
	app := strings.ToLower(e.App)

	// Session lifecycle.
	switch {
	case app == "systemd-logind":
		if f, ok := logindNew.Fields(e.Message); ok {
			session = e.Node + ":" + f["id"]
			actor = f["user"]
			// logind numbers sessions from 1 after a boot, so a new session
			// may reuse a key sealed within the hour. Its start comes from
			// the same node as its old end, so in order: a fresh session.
			delete(t.sealedAt, "session|"+session)
			h := t.get("session", session, e)
			h.open, h.Actor = true, actor
		} else if f, ok := logindRemoved.Fields(e.Message); ok {
			session = e.Node + ":" + f["id"]
			t.closeAt(t.get("session", session, e), now, "closed")
		}
	case app == "sshd" || app == "sshd-session": // OpenSSH 9.8+ logs logins as sshd-session
		if f, ok := sshAccepted.Fields(e.Message); ok {
			actor = f["user"]
			if session != "" {
				h := t.get("session", session, e)
				h.From, h.Actor = f["from"], actor
			} else if e.PID > 0 && len(t.logins) < 10000 {
				t.logins[e.Node+"|"+strconv.Itoa(e.PID)] = pendingLogin{from: f["from"], at: now}
			}
		} else if session != "" && e.PID > 0 {
			k := e.Node + "|" + strconv.Itoa(e.PID)
			if p, ok := t.logins[k]; ok {
				if h := t.get("session", session, e); h.From == "" {
					h.From = p.from
				}
				delete(t.logins, k)
			}
		}
	case app == "sudo":
		if f, ok := sudoCmd.Fields(e.Message); ok {
			actor = f["user"]
			if session != "" {
				h := t.get("session", session, e)
				h.Privilege++
				h.addCommand(f["cmd"])
			}
		}
	case app == "su":
		if f, ok := suLine.Fields(e.Message); ok {
			actor = f["user"]
			if session != "" {
				t.get("session", session, e).Privilege++
			}
		}
	}
	// Jobs.
	job := jobOf(e)
	if strings.HasPrefix(app, "slurm") {
		if f, ok := jobStart.Fields(e.Message); ok {
			job = first(f["a"], f["b"], f["c"])
			h := t.get("job", job, e)
			h.open = true
			if u := first(f["uid"], f["uid2"]); u != "" {
				h.UID = u
				if h.Actor == "" || strings.HasPrefix(h.Actor, "uid:") {
					h.Actor = first(t.name(e.Node, u), "uid:"+u)
				}
			}
			for _, n := range expandNodes(f["nodes"]) {
				h.addNode(n)
			}
		} else if f, ok := jobSubmit.Fields(e.Message); ok {
			job = f["id"]
			if f["uid"] != "" {
				t.get("job", job, e).UID = f["uid"]
			}
		}
		if f, ok := jobUser.Fields(e.Message); ok {
			job = f["id"]
			h := t.get("job", job, e)
			h.Actor = f["user"]
			if f["uid"] != "" {
				h.UID = f["uid"]
			}
		}
		if f, ok := jobDone.Fields(e.Message); ok {
			job = f["id"]
			h := t.get("job", job, e)
			if f["rc"] != "" {
				h.ExitCode = f["rc"]
			} else if f["sig"] != "" {
				h.ExitCode = "signal " + f["sig"]
			}
			t.closeAt(h, now, "closed")
		} else if f, ok := jobKill.Fields(e.Message); ok {
			job = f["id"]
			t.closeAt(t.get("job", job, e), now, "cancelled")
		} else if f, ok := jobTimeout.Fields(e.Message); ok {
			job = f["id"]
			t.closeAt(t.get("job", job, e), now, "timeout")
		} else if f, ok := jobRejected.Fields(e.Message); ok {
			job = f["id"]
			t.closeAt(t.get("job", job, e), now, "rejected")
		} else if f, ok := jobStepDone.Fields(e.Message); ok {
			// One node's part of the job ended; the job ends at slurmctld.
			job = f["id"]
		}
	}

	if session != "" {
		h := t.get("session", session, e)
		if h.Actor == "" || strings.HasPrefix(h.Actor, "uid:") && actor != "" && !strings.HasPrefix(actor, "uid:") {
			h.Actor = actor // a name learned since replaces a bare uid
		}
		if h.UID == "" {
			h.UID = uid
		}
		if actor == "" {
			actor = h.Actor
		}
		t.touch(h, e)
		e.SetField(FieldSession, session)
	}
	if job != "" {
		h := t.get("job", job, e)
		if actor == "" {
			actor = h.Actor
		}
		t.touch(h, e)
		e.SetField(FieldJob, job)
	}
	if actor != "" {
		e.SetField(FieldActor, actor)
	}
}

// Rule counts a rule's match against the event's session and job. The
// pipeline calls it after the detectors, which run after Apply.
func (t *Tracker) Rule(e *event.Event, rule string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range []string{"session|" + e.Get(FieldSession), "job|" + e.Get(FieldJob)} {
		if h := t.hot[k]; h != nil {
			if h.Rules == nil {
				h.Rules = map[string]int{}
			}
			h.Rules[rule]++
		}
	}
}

// unlockedEmit hands sealed summaries out; called with the lock held, so
// seal must not call back into the tracker.
func (t *Tracker) unlockedEmit(sealed []Summary, seal func(Summary)) {
	for _, s := range sealed {
		if seal != nil {
			seal(s)
		}
	}
}

// closeAt notes that h's end was logged; Tick seals it after the grace
// period. The first end logged decides the state (a cancel, then the
// completion that follows it, is "cancelled").
func (t *Tracker) closeAt(h *hot, now time.Time, state string) {
	if h.closing.IsZero() {
		h.closing, h.endState = now, state
	}
}

// Tick seals what ended (after the grace period), went quiet, or never ended.
func (t *Tracker) Tick(now time.Time, seal func(Summary)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Summary
	for _, h := range t.hot {
		idle := t.cfg.Idle.D()
		if h.Kind == "job" && h.open {
			idle = t.cfg.JobIdle.D()
		}
		switch {
		case !h.closing.IsZero() && now.Sub(h.closing) >= t.cfg.Grace.D():
			out = append(out, t.seal(h, now, h.End, h.endState))
		case now.Sub(h.End) > idle:
			out = append(out, t.seal(h, now, h.End, "idle"))
		case now.Sub(h.Start) > t.cfg.MaxJobAge.D():
			out = append(out, t.seal(h, now, h.End, "aged"))
		}
	}
	if now.Sub(t.lastPrune) > time.Minute {
		for k, at := range t.sealedAt {
			if now.Sub(at) > time.Hour {
				delete(t.sealedAt, k)
			}
		}
		for k, p := range t.logins {
			if now.Sub(p.at) > 5*time.Minute {
				delete(t.logins, k)
			}
		}
		t.lastPrune = now
	}
	slices.SortFunc(out, func(a, b Summary) int { return a.End.Compare(b.End) })
	t.unlockedEmit(out, seal)
}

// Flush seals everything, at shutdown of a replay.
func (t *Tracker) Flush(seal func(Summary)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []Summary
	for _, h := range t.hot {
		state := "shutdown"
		if !h.closing.IsZero() {
			state = h.endState
		}
		out = append(out, t.seal(h, h.End, h.End, state))
	}
	t.unlockedEmit(out, seal)
}

// Hot lists open sessions and jobs, newest first.
func (t *Tracker) Hot() []Summary {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Summary, 0, len(t.hot))
	for _, h := range t.hot {
		s := h.Summary
		s.Templates = len(h.templates)
		s.Seconds = s.End.Sub(s.Start).Seconds()
		s.State = "open"
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Summary) int { return b.End.Compare(a.End) })
	return out
}

type Stats struct {
	Hot     int   `json:"hot"`
	Sealed  int64 `json:"sealed"`
	Late    int64 `json:"late"`    // lines for a session or job already sealed (tagged, not counted in it)
	Dropped int64 `json:"dropped"` // not tracked: the hot set was full
}

func (t *Tracker) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Stats{Hot: len(t.hot), Sealed: t.sealed, Late: t.late, Dropped: t.dropped}
}

// get returns the hot entry for kind|key, creating it. For something sealed
// in the last hour, or when the hot set is full, it returns a scratch entry
// that isn't kept, so the line is tagged but nothing reopens.
func (t *Tracker) get(kind, key string, e *event.Event) *hot {
	k := kind + "|" + key
	if h := t.hot[k]; h != nil {
		return h
	}
	h := &hot{Summary: Summary{Kind: kind, Key: key, Start: e.Received, End: e.Received}, templates: map[string]bool{}}
	switch {
	case !t.sealedAt[k].IsZero():
		t.lineLate = true
	case len(t.hot) >= t.cfg.MaxHot:
		t.dropped++
	default:
		h.kept = true
		t.hot[k] = h
	}
	return h
}

func (t *Tracker) touch(h *hot, e *event.Event) {
	h.Events++
	if e.Received.After(h.End) {
		h.End = e.Received
	}
	if e.Received.Before(h.Start) {
		h.Start = e.Received
	}
	h.addNode(e.Node)
	if h.Apps == nil {
		h.Apps, h.Severity = map[string]int{}, map[string]int{}
	}
	if app := e.App; app != "" && (len(h.Apps) < 32 || h.Apps[app] > 0) {
		h.Apps[app]++
	}
	if e.Severity != "" {
		h.Severity[e.Severity]++
	}
	if e.TemplateID != "" && len(h.templates) < 4096 {
		h.templates[e.TemplateID] = true
	}
	if exe := e.Get("audit.exe"); exe != "" && strings.Contains(e.Get("audit.types"), "EXECVE") {
		h.addCommand(strings.Trim(exe, `"`))
	}
	// A privilege change: running as someone other than the login user
	// (sudo's children), or with root's effective uid (a setuid program).
	a, u, eu := e.Get("audit.auid"), e.Get("audit.uid"), e.Get("audit.euid")
	if a != "" && a != "4294967295" && a != "unset" && (u != "" && a != u || eu == "0" && a != "0") {
		h.Privilege++
	}
}

func (h *hot) addNode(n string) {
	if n != "" && !slices.Contains(h.Nodes, n) && len(h.Nodes) < 4096 {
		h.Nodes = append(h.Nodes, n)
	}
}

func (h *hot) addCommand(c string) {
	if c != "" && len(h.Commands) < 20 && !slices.Contains(h.Commands, c) {
		h.Commands = append(h.Commands, c)
	}
}

func (t *Tracker) seal(h *hot, now, end time.Time, state string) Summary {
	k := h.Kind + "|" + h.Key
	delete(t.hot, k)
	t.sealedAt[k] = now
	t.sealed++
	s := h.Summary
	if end.After(s.End) {
		s.End = end
	}
	s.State = state
	s.Templates = len(h.templates)
	s.Seconds = s.End.Sub(s.Start).Seconds()
	slices.Sort(s.Nodes)
	return s
}

// actor is the login user an event names: auditd's auid, journald's
// _AUDIT_LOGINUID, else nothing (lines naming a user are handled by app).
func (t *Tracker) actor(e *event.Event) (name, uid string) {
	uid = first(e.Get("audit.auid"), e.Get("_AUDIT_LOGINUID"))
	if uid == "" || uid == "4294967295" || uid == "-1" || uid == "unset" {
		// systemd-coredump logs as root; the crashed process's user is in
		// its fields (its real uid: a setuid program keeps the caller's).
		uid = e.Get("COREDUMP_UID")
	}
	if uid == "" || uid == "4294967295" || uid == "-1" || uid == "unset" {
		return "", ""
	}
	if n := e.Get("audit.AUID"); n != "" { // ENRICHED audit format names it
		return strings.Trim(n, `"`), uid
	}
	if n := t.name(e.Node, uid); n != "" {
		return n, uid
	}
	return "uid:" + uid, uid
}

func (t *Tracker) learnUID(node, uid, user string) {
	if uid == "" || user == "" || len(t.uids) > 100000 {
		return
	}
	t.uids[node+"|"+uid] = user
	t.uids["*|"+uid] = user
}

// name is the user with this uid: as seen on the node, else anywhere. A
// cluster's users come from one directory (LDAP, SSSD, a shared passwd),
// so alice's uid on the login node is alice's uid where her job runs.
func (t *Tracker) name(node, uid string) string {
	if uid == "0" {
		return "root"
	}
	return first(t.uids[node+"|"+uid], t.uids["*|"+uid])
}

func sessionID(e *event.Event) string {
	id := first(e.Get("_AUDIT_SESSION"), e.Get("audit.ses"), e.Get("COREDUMP_SESSION"))
	if id == "" || id == "4294967295" || id == "-1" {
		return ""
	}
	return id
}

func jobOf(e *event.Event) string {
	if f, ok := jobStepLine.Fields(e.Message); ok {
		return f["id"]
	}
	if cg := e.Get("_SYSTEMD_CGROUP"); cg != "" {
		if f, ok := jobCgroup.Fields(cg); ok {
			return f["id"]
		}
	}
	return ""
}

// expandNodes turns a Slurm hostlist ("r1n[01-02],r2n01") into names.
func expandNodes(list string) []string {
	var out []string
	for list != "" {
		// split on commas outside brackets
		depth, i := 0, 0
		for ; i < len(list); i++ {
			if list[i] == '[' {
				depth++
			} else if list[i] == ']' {
				depth--
			} else if list[i] == ',' && depth == 0 {
				break
			}
		}
		item := list[:i]
		if i < len(list) {
			list = list[i+1:]
		} else {
			list = ""
		}
		open := strings.IndexByte(item, '[')
		if open < 0 || !strings.HasSuffix(item, "]") {
			out = append(out, item)
			continue
		}
		prefix, ranges := item[:open], item[open+1:len(item)-1]
		for _, r := range strings.Split(ranges, ",") {
			lo, hi, isRange := strings.Cut(r, "-")
			if !isRange {
				out = append(out, prefix+lo)
				continue
			}
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || b < a || b-a > 10000 {
				continue
			}
			for n := a; n <= b; n++ {
				out = append(out, prefix+pad(n, len(lo)))
			}
		}
	}
	return out
}

func pad(n, width int) string {
	s := strconv.Itoa(n)
	for len(s) < width {
		s = "0" + s
	}
	return s
}

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// State persists the hot set and learned user names across restarts.
type state struct {
	Hot  []hotState        `json:"hot"`
	UIDs map[string]string `json:"uids"`
}

type hotState struct {
	Summary
	Templates []string  `json:"template_ids"`
	Open      bool      `json:"open"`
	Closing   time.Time `json:"closing,omitzero"`
	EndState  string    `json:"end_state,omitempty"`
}

func (t *Tracker) Save() ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := state{UIDs: t.uids}
	for _, h := range t.hot {
		s.Hot = append(s.Hot, hotState{Summary: h.Summary, Templates: slices.Collect(maps.Keys(h.templates)), Open: h.open,
			Closing: h.closing, EndState: h.endState})
	}
	return json.Marshal(s)
}

func (t *Tracker) Load(b []byte) error {
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if s.UIDs != nil {
		t.uids = s.UIDs
	}
	for _, hs := range s.Hot {
		h := &hot{Summary: hs.Summary, templates: map[string]bool{}, open: hs.Open, closing: hs.Closing, endState: hs.EndState, kept: true}
		for _, id := range hs.Templates {
			h.templates[id] = true
		}
		t.hot[h.Kind+"|"+h.Key] = h
	}
	return nil
}
