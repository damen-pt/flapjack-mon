// Package audit reassembles Linux audit records into one event per audit
// event.
//
// The kernel writes one audit event as several records that share a
// timestamp and serial number: SYSCALL, then EXECVE, CWD, PATH, PROCTITLE
// and the like, ended by EOE. Read line by line they are unrelated
// messages, and no single line says "alice ran curl as root in /tmp". The
// assembler holds records until their event is complete (EOE, or a short
// wait for events that have none), then emits one event whose message
// names the record types and the fields that matter:
//
//	EXECVE syscall=execve key="exec" success=yes auid=1000 uid=0 exe="/usr/bin/curl" cmd="curl -s http://x" name="/usr/bin/curl"
//	USER_AUTH op=PAM:authentication acct="alice" exe="/usr/bin/su" terminal=pts/0 res=failed auid=1000 uid=1000
//	AVC avc:  denied  { read } for  pid=7 comm="x" name="shadow" ... tclass=file permissive=0
//
// and whose fields hold the same values under "audit.*" (audit.exe,
// audit.key, audit.name…), with the original lines in raw.
//
// Records are recognised in three shapes: audit.log lines ("type=SYSCALL
// msg=audit(1734.123:42): …", optionally after "node=host "), as written by
// auditd and sent by audisp-syslog or a file tail; kernel log lines
// ("type=1300 audit(1734.123:42): …"), when auditd isn't running; and
// journald entries with _AUDIT_ID and _AUDIT_TYPE_NAME fields.
package audit

import (
	"cmp"
	"encoding/hex"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/units"
)

type Config struct {
	// Disabled leaves audit records as separate events.
	Disabled bool `json:"disabled,omitempty"`
	// Wait is how long an event's records are held when no EOE record ends
	// it (default 2s). Records of user-space events (USER_*, CRED_*,
	// SERVICE_*) are single and go out at once.
	Wait units.Duration `json:"wait,omitempty"`
}

const (
	maxRecords = 64    // records in one event before it's sent as is
	maxPending = 10000 // events waiting for their last record
	maxRaw     = 16 << 10
)

// Record is one audit record.
type Record struct {
	Node   string // from a "node=" prefix (auditd's name_format)
	Type   string // SYSCALL, PATH, USER_LOGIN …
	Time   time.Time
	Serial uint64
	Body   string // after "audit(…): "
}

// ParseRecord recognises an audit record in an event.
func ParseRecord(e *event.Event) (Record, bool) {
	var r Record
	if id, ok := e.Fields["_AUDIT_ID"]; ok { // journald
		serial, err := strconv.ParseUint(toString(id), 10, 64)
		if err != nil {
			return r, false
		}
		r.Serial, r.Time = serial, e.Time
		r.Type = toString(e.Fields["_AUDIT_TYPE_NAME"])
		if r.Type == "" {
			r.Type = typeName(toString(e.Fields["_AUDIT_TYPE"]))
		}
		if r.Type == "" {
			return r, false
		}
		r.Body = strings.TrimPrefix(e.Message, r.Type+" ")
		return r, true
	}
	s := e.Message
	if rest, ok := strings.CutPrefix(s, "node="); ok {
		node, rest, ok := strings.Cut(rest, " ")
		if !ok {
			return r, false
		}
		r.Node, s = node, rest
	}
	rest, ok := strings.CutPrefix(s, "type=")
	if !ok {
		return r, false
	}
	typ, rest, ok := strings.Cut(rest, " ")
	if !ok {
		return r, false
	}
	rest = strings.TrimPrefix(rest, "msg=")
	if rest, ok = strings.CutPrefix(rest, "audit("); !ok {
		return r, false
	}
	stamp, body, ok := strings.Cut(rest, "):")
	if !ok {
		return r, false
	}
	secs, serial, ok := strings.Cut(stamp, ":")
	if !ok {
		return r, false
	}
	var err error
	if r.Serial, err = strconv.ParseUint(serial, 10, 64); err != nil {
		return r, false
	}
	sec, frac, _ := strings.Cut(secs, ".")
	s64, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return r, false
	}
	ms, _ := strconv.ParseInt((frac + "000")[:3], 10, 64)
	r.Time = time.Unix(s64, ms*int64(time.Millisecond)).UTC()
	r.Type = typeName(typ)
	r.Body = strings.TrimPrefix(body, " ")
	return r, true
}

// Stats counts what the assembler did.
type Stats struct {
	Records int64 `json:"records"` // audit records read
	Events  int64 `json:"events"`  // events emitted
	Pending int   `json:"pending"` // events waiting for more records
}

// Assembler groups records by node and serial. It isn't safe for
// concurrent use: the pipeline calls it from its one goroutine.
type Assembler struct {
	wait      time.Duration
	pending   map[key]*group
	lastFlush time.Time
	stats     Stats
}

type key struct {
	node   string
	serial uint64
	sec    int64 // serials restart at boot
}

type group struct {
	first   event.Event
	node    string
	records []Record
	raws    []string
	at      time.Time
}

func New(cfg Config) *Assembler {
	w := cfg.Wait.D()
	if w <= 0 {
		w = 2 * time.Second
	}
	return &Assembler{wait: w, pending: map[key]*group{}}
}

func (a *Assembler) Stats() Stats {
	s := a.stats
	s.Pending = len(a.pending)
	return s
}

// Add takes an event. It returns false when the event isn't an audit
// record; the caller processes it as usual. Audit records are kept until
// their event is complete and then sent through out as one event.
func (a *Assembler) Add(e event.Event, out func(event.Event)) bool {
	r, ok := ParseRecord(&e)
	if !ok {
		return false
	}
	a.stats.Records++
	node := r.Node
	if node == "" {
		node = e.Node
	}
	k := key{node, r.Serial, r.Time.Unix()}
	g := a.pending[k]
	if r.Type == "EOE" {
		if g != nil {
			delete(a.pending, k)
			a.emit(g, out)
		}
		return true
	}
	raw := e.Raw
	if raw == "" {
		raw = e.Message
	}
	if g == nil {
		g = &group{first: e, node: node, at: e.Received}
		if standalone(r.Type) {
			g.records, g.raws = []Record{r}, []string{raw}
			a.emit(g, out)
			return true
		}
		a.pending[k] = g
	}
	g.records = append(g.records, r)
	g.raws = append(g.raws, raw)
	if len(g.records) >= maxRecords {
		delete(a.pending, k)
		a.emit(g, out)
	}
	if len(a.pending) > maxPending {
		a.Flush(e.Received.Add(a.wait), out) // a flood without EOEs: send everything
	} else if e.Received.Sub(a.lastFlush) >= a.wait {
		a.Flush(e.Received, out)
	}
	return true
}

// Flush sends events whose records have waited at least the wait time, in
// the order their first records arrived.
func (a *Assembler) Flush(now time.Time, out func(event.Event)) {
	a.lastFlush = now
	if len(a.pending) == 0 {
		return
	}
	var ready []*group
	for k, g := range a.pending {
		if now.Sub(g.at) >= a.wait {
			ready = append(ready, g)
			delete(a.pending, k)
		}
	}
	slices.SortFunc(ready, func(x, y *group) int {
		if c := x.at.Compare(y.at); c != 0 {
			return c
		}
		return cmp.Compare(x.records[0].Serial, y.records[0].Serial)
	})
	for _, g := range ready {
		a.emit(g, out)
	}
}

func (a *Assembler) emit(g *group, out func(event.Event)) {
	a.stats.Events++
	e := g.first
	s := summarize(g.records)
	s.fields["audit.serial"] = strconv.FormatUint(g.records[0].Serial, 10)
	e.App = "audit"
	e.Node = g.node
	if t := g.records[0].Time; !t.IsZero() {
		e.Time = t
	}
	e.Message = s.message
	e.Fields = s.fields
	e.Severity = s.severity
	if s.pid > 0 {
		e.PID = s.pid
	}
	raw := strings.Join(g.raws, "\n")
	if len(raw) > maxRaw {
		raw = raw[:maxRaw]
	}
	e.Raw = raw
	e.Template, e.TemplateID = "", ""
	out(e)
}

// standalone reports record types that are a whole event on their own:
// messages from user space (PAM, systemd, account tools). Kernel records
// wait for EOE or the timeout.
func standalone(t string) bool {
	for _, p := range []string{"USER_", "CRED_", "CRYPTO_", "SERVICE_", "DAEMON_", "ADD_", "DEL_", "GRP_",
		"ACCT_", "ROLE_", "SYSTEM_", "VIRT_", "RESP_", "LABEL_", "ANOM_LOGIN", "ANOM_ADD_ACCT",
		"ANOM_DEL_ACCT", "ANOM_MOD_ACCT", "ANOM_ROOT_TRANS", "TRUSTED_APP", "SOFTWARE_UPDATE",
		"CHGRP_ID", "CHUSER_ID", "AUDIT_"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// --- the summary ---

type kv struct {
	k, v   string
	quoted bool
}

// splitFields splits a record body into key=value pairs. A value is
// "quoted", 'single-quoted' (a user message's msg='…') or bare up to the
// next space. Words without '=' (an AVC's "denied { read } for") are
// skipped. 0x1d separates the fields auditd adds with log_format=ENRICHED.
func splitFields(s string) []kv {
	var out []kv
	for {
		s = strings.TrimLeft(s, " \x1d")
		if s == "" {
			return out
		}
		eq := strings.IndexByte(s, '=')
		sp := strings.IndexAny(s, " \x1d")
		if eq <= 0 || (sp >= 0 && sp < eq) {
			if sp < 0 {
				return out
			}
			s = s[sp:]
			continue
		}
		k, rest := s[:eq], s[eq+1:]
		var v string
		quoted := false
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			q := rest[0]
			end := strings.IndexByte(rest[1:], q)
			if end < 0 {
				v, s = rest[1:], ""
			} else {
				v, s = rest[1:1+end], rest[2+end:]
			}
			quoted = true
		} else if sp := strings.IndexAny(rest, " \x1d"); sp >= 0 {
			v, s = rest[:sp], rest[sp:]
		} else {
			v, s = rest, ""
		}
		out = append(out, kv{k, v, quoted})
	}
}

// encodedKeys are fields the kernel and auditd hex-encode when the value
// holds spaces, quotes or control characters (and quote otherwise).
var encodedKeys = map[string]bool{"name": true, "cwd": true, "exe": true, "comm": true, "proctitle": true,
	"acct": true, "path": true, "cmd": true, "data": true, "key": true, "new": true, "old": true, "ocomm": true}

// value decodes a field. text reports a string value (quoted or decoded),
// which the message quotes.
func value(p kv) (v string, text bool) {
	if p.quoted {
		return p.v, true
	}
	if (encodedKeys[p.k] || isArg(p.k)) && isHex(p.v) {
		b, _ := hex.DecodeString(p.v)
		s := strings.TrimRight(string(b), "\x00")
		s = strings.NewReplacer("\x00", " ", "\x01", ",").Replace(s)
		return s, true
	}
	return p.v, false
}

func isHex(s string) bool {
	if s == "" || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// isArg matches EXECVE's a0, a1 … and long-argument chunks a1[0].
func isArg(k string) bool {
	if len(k) < 2 || k[0] != 'a' {
		return false
	}
	i := 1
	for i < len(k) && k[i] >= '0' && k[i] <= '9' {
		i++
	}
	return i > 1 && (i == len(k) || k[i] == '[')
}

// dropKeys are left out of the message (they're noise or say who in a less
// useful way); some still become fields.
var dropKeys = map[string]bool{"pid": true, "ses": true, "subj": true, "grantors": true, "fp": true,
	"spid": true, "suid": true, "rport": true, "laddr": true, "lport": true, "direction": true,
	"old-auid": true, "old-ses": true, "msg": true, "argc": true, "items": true, "arch": true,
	"a0": true, "a1": true, "a2": true, "a3": true, "per": true, "ppid": true, "gid": true, "egid": true,
	"sgid": true, "fsgid": true, "fsuid": true, "ino": true, "mode": true, "ouid": true, "ogid": true,
	"rdev": true, "cap_fp": true, "cap_fi": true, "cap_fe": true, "cap_fver": true, "cap_frootid": true}

// auxiliary records describe a syscall event; the first other record names it.
var auxiliary = map[string]bool{"SYSCALL": true, "EXECVE": true, "CWD": true, "PATH": true,
	"PROCTITLE": true, "EOE": true, "SOCKADDR": true, "BPRM_FCAPS": true, "MMAP": true,
	"FD_PAIR": true, "OBJ_PID": true, "IPC": true}

type summary struct {
	message  string
	fields   map[string]any
	severity string
	pid      int
}

func empty(v string) bool { return v == "" || v == "?" || v == "(null)" || v == "(none)" }

func summarize(recs []Record) summary {
	f := map[string]any{}
	set := func(k, v string) {
		if empty(v) {
			return
		}
		if _, ok := f["audit."+k]; !ok {
			f["audit."+k] = v
		}
	}
	var types []string
	var sys []kv
	var primary *Record
	var cwd, proctitle string
	args := map[int]string{}
	var paths []kv // name, nametype
	hasExecve := false
	for i := range recs {
		r := &recs[i]
		if !slices.Contains(types, r.Type) {
			types = append(types, r.Type)
		}
		switch r.Type {
		case "SYSCALL":
			if sys == nil {
				sys = splitFields(r.Body)
			}
		case "EXECVE":
			hasExecve = true
			for _, p := range splitFields(r.Body) {
				if !isArg(p.k) {
					continue
				}
				v, _ := value(p)
				n, chunk := argIndex(p.k)
				if chunk {
					args[n] += v
				} else {
					args[n] = v
				}
			}
		case "CWD":
			for _, p := range splitFields(r.Body) {
				if p.k == "cwd" {
					cwd, _ = value(p)
				}
			}
		case "PATH":
			var name, nametype string
			for _, p := range splitFields(r.Body) {
				switch p.k {
				case "name":
					name, _ = value(p)
				case "nametype":
					nametype = p.v
				}
			}
			if !empty(name) {
				paths = append(paths, kv{name, nametype, false})
			}
		case "PROCTITLE":
			for _, p := range splitFields(r.Body) {
				if p.k == "proctitle" {
					proctitle, _ = value(p)
				}
			}
		default:
			if primary == nil && !auxiliary[r.Type] {
				primary = r
			}
		}
	}
	name := ""
	switch {
	case primary != nil:
		name = primary.Type
	case hasExecve:
		name = "EXECVE"
	case sys != nil:
		name = "SYSCALL"
	default:
		name = recs[0].Type
	}
	set("type", name)
	f["audit.types"] = strings.Join(types, ",")

	var parts []string
	add := func(k, v string, text bool) {
		if empty(v) {
			return
		}
		if text {
			v = strconv.Quote(v)
		}
		parts = append(parts, k+"="+v)
	}
	sum := summary{severity: "info"}
	failed := false
	if primary != nil {
		if strings.HasPrefix(primary.Type, "AVC") || primary.Type == "USER_AVC" || primary.Type == "SELINUX_ERR" {
			// Keep the denial as written: SELinux rules match on it.
			parts = append(parts, strings.TrimSpace(primary.Body))
			if strings.Contains(primary.Body, "denied") {
				sum.severity = "warning"
			}
		}
		for _, p := range flatten(splitFields(primary.Body)) {
			v, text := value(p)
			if p.k == "auid" || p.k == "uid" {
				v = user(v)
			}
			switch p.k {
			case "pid":
				sum.pid, _ = strconv.Atoi(v)
			case "res", "result", "success":
				if v == "failed" || v == "failure" || v == "no" || (v == "0" && p.k == "res") {
					failed = true
				}
			}
			set(p.k, v)
			if !strings.HasPrefix(primary.Type, "AVC") && primary.Type != "USER_AVC" && primary.Type != "SELINUX_ERR" && !dropKeys[p.k] {
				add(p.k, v, text)
			}
		}
	}
	if sys != nil {
		get := func(k string) (string, bool) {
			for _, p := range sys {
				if p.k == k {
					return value(p)
				}
			}
			return "", false
		}
		sc, _ := get("SYSCALL") // log_format=ENRICHED
		if sc == "" {
			arch, _ := get("arch")
			num, _ := get("syscall")
			sc = syscallName(arch, num)
		}
		key, _ := get("key")
		success, _ := get("success")
		auid, _ := get("AUID")
		if auid == "" {
			auid, _ = get("auid")
			auid = user(auid)
		}
		uid, _ := get("UID")
		if uid == "" {
			uid, _ = get("uid")
			uid = user(uid)
		}
		exe, _ := get("exe")
		comm, _ := get("comm")
		add("syscall", sc, false)
		add("key", key, true)
		add("success", success, false)
		add("auid", auid, false)
		add("uid", uid, false)
		add("exe", exe, true)
		if exe == "" {
			add("comm", comm, true)
		}
		if success == "no" {
			failed = true
		}
		for _, k := range []string{"syscall", "key", "success", "exit", "auid", "uid", "euid", "exe", "comm", "tty", "ses", "ppid"} {
			v, _ := get(k)
			switch k {
			case "syscall":
				v = sc
			case "auid":
				v = auid
			case "uid":
				v = uid
			case "euid":
				v = user(v)
			}
			set(k, v)
		}
		if pid, _ := get("pid"); pid != "" {
			sum.pid, _ = strconv.Atoi(pid)
		}
	}
	cmd := proctitle
	if len(args) > 0 {
		cmd = joinArgs(args)
	}
	if len(cmd) > 1024 {
		cmd = cmd[:1024]
	}
	add("cmd", cmd, true)
	set("cmd", cmd)
	set("cwd", cwd)
	names := pathNames(paths, cwd)
	for i, n := range names {
		if i < 4 {
			add("name", n, true)
		}
	}
	if len(names) > 0 {
		set("name", strings.Join(names, ","))
	}
	if failed || strings.HasPrefix(name, "ANOM_") {
		sum.severity = "warning"
	}
	sum.message = name
	if len(parts) > 0 {
		sum.message += " " + strings.Join(parts, " ")
	}
	sum.fields = f
	return sum
}

// flatten puts a user message's msg='…' fields first, then the outer ones.
func flatten(kvs []kv) []kv {
	var inner, outer []kv
	for _, p := range kvs {
		if p.k == "msg" && p.quoted {
			inner = append(inner, splitFields(p.v)...)
			continue
		}
		outer = append(outer, p)
	}
	return append(inner, outer...)
}

// user renders a uid: the unset login uid as "unset".
func user(v string) string {
	if v == "4294967295" || v == "-1" {
		return "unset"
	}
	return v
}

func argIndex(k string) (n int, chunk bool) {
	end := strings.IndexByte(k, '[')
	if end < 0 {
		end = len(k)
	}
	n, _ = strconv.Atoi(k[1:end])
	return n, end < len(k)
}

func joinArgs(args map[int]string) string {
	idx := make([]int, 0, len(args))
	for i := range args {
		idx = append(idx, i)
	}
	slices.Sort(idx)
	var b strings.Builder
	for i, n := range idx {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(args[n])
		if b.Len() > 1024 {
			break
		}
	}
	return b.String()
}

// pathNames returns PATH names, made absolute against the CWD, the ones
// acted on before their PARENT directories.
func pathNames(paths []kv, cwd string) []string {
	var first, parents []string
	for _, p := range paths {
		n := p.k
		if !strings.HasPrefix(n, "/") && cwd != "" {
			n = path.Join(cwd, n)
		}
		if p.v == "PARENT" {
			parents = append(parents, n)
		} else {
			first = append(first, n)
		}
	}
	var out []string
	for _, n := range append(first, parents...) {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
		if len(out) == 8 {
			break
		}
	}
	return out
}

func toString(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case nil:
		return ""
	case interface{ String() string }:
		return v.String()
	}
	return ""
}
