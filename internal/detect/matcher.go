package detect

import (
	"fmt"
	"regexp"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/match"
)

// matcher is the line test rules, trends, sequence steps and exec share:
// an optional regex on the app, one on the message (named groups become
// fields), and an optional regex that rules a line out. Message patterns
// carry a literal prefilter (package match), so the regexes run only on
// lines that contain their fixed text.
type matcher struct {
	app, msg, not *match.Pattern
}

// newMatcher compiles the three patterns; app and not may be empty. what
// names the owner in errors ("rule ssh.root").
func newMatcher(what, app, msg, not string) (matcher, error) {
	var m matcher
	var err error
	if msg == "" {
		return m, fmt.Errorf("%s: match is required", what)
	}
	if m.msg, err = match.Compile(msg); err != nil {
		return m, fmt.Errorf("%s: match: %w", what, err)
	}
	if app != "" {
		if m.app, err = match.Compile(app); err != nil {
			return m, fmt.Errorf("%s: app: %w", what, err)
		}
	}
	if not != "" {
		if m.not, err = match.Compile(not); err != nil {
			return m, fmt.Errorf("%s: not: %w", what, err)
		}
	}
	return m, nil
}

// match reports whether e matches, with the message's named groups.
func (m *matcher) match(e *event.Event) (map[string]string, bool) {
	if !m.msg.May(e.Message) || m.app != nil && !m.app.MatchString(e.App) {
		return nil, false
	}
	f, ok := m.msg.Fields(e.Message)
	if !ok || m.not != nil && m.not.MatchString(e.Message) {
		return nil, false
	}
	return f, true
}

// matches is match without the fields.
func (m *matcher) matches(e *event.Event) bool {
	if !m.msg.May(e.Message) || m.app != nil && !m.app.MatchString(e.App) || !m.msg.MatchString(e.Message) {
		return false
	}
	return m.not == nil || !m.not.MatchString(e.Message)
}

var placeholder = regexp.MustCompile(`\{\{\s*([\w.]+)\s*\}\}`)

// expand fills "{{key}}" placeholders in a summary; unknown keys read "?".
func expand(tmpl string, lookup func(key string) string) string {
	return placeholder.ReplaceAllStringFunc(tmpl, func(p string) string {
		if v := lookup(placeholder.FindStringSubmatch(p)[1]); v != "" {
			return v
		}
		return "?"
	})
}
