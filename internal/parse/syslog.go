// Package parse turns raw input (syslog lines, Logstash or other JSON
// documents) into Flapmon events.
package parse

import (
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/damen-pt/flapmon/internal/event"
)

var facilities = []string{
	"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
	"uucp", "cron", "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
	"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
}

// FacilityName maps a syslog facility number to its name.
func FacilityName(n int) string {
	if n < 0 || n >= len(facilities) {
		return ""
	}
	return facilities[n]
}

// Syslog parses one syslog line: RFC 5424, RFC 3164 (BSD), rsyslog's
// RFC 3339 forward format, or a /var/log/messages line without a PRI. ok is
// false when nothing syslog-shaped was found; the event then carries the
// whole line as its message.
func Syslog(line string, now time.Time) (e event.Event, ok bool) {
	s := strings.TrimRight(line, "\r\n\x00")
	e = event.Event{Source: "syslog", Received: now, Raw: s}
	hadPRI := false
	if strings.HasPrefix(s, "<") {
		if end := strings.IndexByte(s, '>'); end > 1 && end <= 4 {
			if pri, err := strconv.Atoi(s[1:end]); err == nil && pri >= 0 && pri <= 191 {
				hadPRI = true
				e.Facility = FacilityName(pri / 8)
				e.Severity = event.SeverityName(pri % 8)
				s = s[end+1:]
			}
		}
	}
	if hadPRI && len(s) > 2 && s[0] >= '1' && s[0] <= '9' && s[1] == ' ' {
		if parse5424(s[2:], &e, now) {
			return e, true
		}
	}

	ts, rest, tsOK := leadingTime(s, now)
	if !tsOK {
		e.Time = now
		e.Message = strings.TrimSpace(s)
		splitTag(&e)
		return e, hadPRI
	}
	e.Time = ts
	host, rest := cut(rest)
	e.Node = host
	e.Message = rest
	splitTag(&e)
	return e, true
}

// parse5424 parses "TIMESTAMP HOST APP PROCID MSGID SD [MSG]".
func parse5424(s string, e *event.Event, now time.Time) bool {
	var f [5]string
	rest := s
	for i := range f {
		f[i], rest = cut(rest)
	}
	if f[0] == "-" {
		e.Time = now
	} else {
		t, err := time.Parse(time.RFC3339Nano, f[0])
		if err != nil {
			return false
		}
		e.Time = t
	}
	e.Node = nilDash(f[1])
	e.App = nilDash(f[2])
	if pid, err := strconv.Atoi(f[3]); err == nil {
		e.PID = pid
	}
	if id := nilDash(f[4]); id != "" {
		e.SetField("msgid", id)
	}
	// Structured data: "-" or one or more [id k="v" ...] blocks.
	if strings.HasPrefix(rest, "-") {
		rest = strings.TrimPrefix(rest, "-")
	} else {
		for strings.HasPrefix(rest, "[") {
			end := sdEnd(rest)
			if end < 0 {
				break
			}
			parseSD(rest[1:end], e)
			rest = rest[end+1:]
		}
	}
	rest = strings.TrimPrefix(strings.TrimPrefix(rest, " "), "\uFEFF")
	e.Message = rest
	return true
}

// sdEnd finds the ']' closing an SD element, skipping quoted values.
func sdEnd(s string) int {
	inQuote := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			inQuote = !inQuote
		case ']':
			if !inQuote {
				return i
			}
		}
	}
	return -1
}

func parseSD(s string, e *event.Event) {
	id, rest := cut(s)
	for rest != "" {
		eq := strings.IndexByte(rest, '=')
		if eq < 0 || eq+1 >= len(rest) || rest[eq+1] != '"' {
			return
		}
		key := strings.TrimSpace(rest[:eq])
		var b strings.Builder
		i := eq + 2
		for ; i < len(rest); i++ {
			c := rest[i]
			if c == '\\' && i+1 < len(rest) {
				i++
				b.WriteByte(rest[i])
				continue
			}
			if c == '"' {
				break
			}
			b.WriteByte(c)
		}
		e.SetField(id+"."+key, b.String())
		if i+1 >= len(rest) {
			return
		}
		rest = strings.TrimLeft(rest[i+1:], " ")
	}
}

// leadingTime reads an RFC 3339 or BSD ("Dec 13 08:41:07") timestamp at the
// start of s.
func leadingTime(s string, now time.Time) (time.Time, string, bool) {
	first, rest := cut(s)
	if len(first) >= 19 && first[4] == '-' {
		if t, err := time.Parse(time.RFC3339Nano, first); err == nil {
			return t, rest, true
		}
		if t, err := time.ParseInLocation("2006-01-02T15:04:05", first, now.Location()); err == nil {
			return t, rest, true
		}
	}
	if len(s) >= 15 && s[3] == ' ' && s[9] == ':' {
		t, err := time.ParseInLocation(time.Stamp, s[:15], now.Location())
		if err != nil {
			// Some senders add milliseconds: "Dec 13 08:41:07.123".
			if len(s) >= 19 {
				if t2, err2 := time.ParseInLocation(time.StampMilli, s[:19], now.Location()); err2 == nil {
					return withYear(t2, now), strings.TrimLeft(s[19:], " "), true
				}
			}
			return time.Time{}, s, false
		}
		return withYear(t, now), strings.TrimLeft(s[15:], " "), true
	}
	return time.Time{}, s, false
}

// withYear gives a year-less BSD timestamp the current year, or last year
// if that would put it more than a day in the future (logs from December
// read in January).
func withYear(t, now time.Time) time.Time {
	t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), now.Location())
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}

// splitTag moves a leading "app[pid]: " or "app: " from the message into
// App and PID.
func splitTag(e *event.Event) {
	if e.App != "" {
		return
	}
	msg := e.Message
	tag, rest := cut(msg)
	if !strings.HasSuffix(tag, ":") || len(tag) < 2 {
		return
	}
	tag = strings.TrimSuffix(tag, ":")
	name := tag
	if i := strings.IndexByte(tag, '['); i > 0 && strings.HasSuffix(tag, "]") {
		name = tag[:i]
		if pid, err := strconv.Atoi(tag[i+1 : len(tag)-1]); err == nil {
			e.PID = pid
		}
	}
	if !validTag(name) {
		return
	}
	e.App = name
	e.Message = rest
}

func validTag(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_./@()", r)) {
			return false
		}
	}
	return true
}

func cut(s string) (string, string) {
	s = strings.TrimLeft(s, " ")
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func nilDash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}
