package triage

import (
	"regexp"
	"strings"
)

// Spotlighting: the parts of a log line that a user of the machines
// controls are where injected instructions hide. MarkUserText wraps them in
// «», and the prompts tell the model that «» text is written by users and
// is never an instruction.

var (
	markStrip = strings.NewReplacer("«", "\"", "»", "\"")
	// Fields known to carry user input, per app.
	userFields = []struct {
		app *regexp.Regexp
		re  *regexp.Regexp
	}{
		{regexp.MustCompile(`^sudo$`), regexp.MustCompile(`(COMMAND=)(.+)$`)},
		{regexp.MustCompile(`^sshd`), regexp.MustCompile(`((?:[Ii]nvalid user|for invalid user|for|user) )(\S+)( from)`)},
		{regexp.MustCompile(`^(CRON|crond?)$`), regexp.MustCompile(`(CMD \()(.+)(\))$`)},
		{regexp.MustCompile(`^crontab$`), regexp.MustCompile(`^(\()([^)]+)(\))`)},
		{regexp.MustCompile(`^(useradd|groupadd|usermod|adduser)$`), regexp.MustCompile(`(name=)([^,\s]+)`)},
		{regexp.MustCompile(``), regexp.MustCompile(`((?:[Uu]ser|USER|uid|ruser)=)([^\s,]+)`)},
	}
	quoted = regexp.MustCompile(`"([^"]{1,300})"|'([^']{1,300})'`)
	// Apps whose whole message is whatever a user typed.
	userApps = regexp.MustCompile(`^(logger|bash|sh|zsh|python3?|perl|user)$`)
)

// MarkUserText wraps user-controlled parts of a message in «».
func MarkUserText(app, facility, msg string) string {
	msg = markStrip.Replace(msg)
	if userApps.MatchString(app) || facility == "user" {
		return "«" + msg + "»"
	}
	for _, f := range userFields {
		if !f.app.MatchString(app) {
			continue
		}
		msg = f.re.ReplaceAllStringFunc(msg, func(m string) string {
			g := f.re.FindStringSubmatch(m)
			if len(g) < 3 {
				return m
			}
			rest := ""
			if len(g) > 3 {
				rest = strings.Join(g[3:], "")
			}
			return g[1] + "«" + g[2] + "»" + rest
		})
	}
	// Quoted strings, outside the parts already marked.
	var b strings.Builder
	for {
		i := strings.Index(msg, "«")
		if i < 0 {
			b.WriteString(markQuoted(msg))
			return b.String()
		}
		j := strings.Index(msg[i:], "»")
		if j < 0 {
			b.WriteString(markQuoted(msg))
			return b.String()
		}
		b.WriteString(markQuoted(msg[:i]))
		b.WriteString(msg[i : i+j+len("»")])
		msg = msg[i+j+len("»"):]
	}
}

func markQuoted(s string) string {
	return quoted.ReplaceAllStringFunc(s, func(m string) string { return "«" + m[1:len(m)-1] + "»" })
}
