// Package match wraps regular expressions with a literal prefilter.
//
// Most log lines match none of the rules, and Go's regexp spends about a
// microsecond per pattern finding that out. Nearly every pattern contains
// fixed text that any match must include ("segfault at", "Out of memory",
// "avc:"). Pattern works that text out from the parsed expression once,
// and checks it with a substring search, which is much cheaper, before
// running the regex. The filter never changes a result: it only skips the
// regex when the regex couldn't match.
package match

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// Prefilter turns the filter on (the default). `flapmon replay
// --no-prefilter` turns it off to measure what it saves. Set it before
// matching starts; it isn't synchronised.
var Prefilter = true

// Pattern is a compiled regular expression with a prefilter.
type Pattern struct {
	re    *regexp.Regexp
	any   []lit // a match contains at least one of these; nil: no filter
	oddKS bool  // some case-insensitive lit has a k or an s (see May)
	names bool  // has named groups
}

type lit struct {
	s    string // lower case when fold
	fold bool
}

// minLit is the shortest required text worth a filter.
const minLit = 3

// Compile parses expr as regexp.Compile does.
func Compile(expr string) (*Pattern, error) {
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	p := &Pattern{re: re}
	for _, n := range re.SubexpNames() {
		if n != "" {
			p.names = true
		}
	}
	if tree, err := syntax.Parse(expr, syntax.Perl); err == nil {
		if r, ok := required(tree); ok && shortest(r) >= minLit {
			p.any = r
			for _, l := range r {
				p.oddKS = p.oddKS || l.fold && strings.ContainsAny(l.s, "ks")
			}
		}
	}
	return p, nil
}

// MustCompile is Compile that panics, for package-level patterns.
func MustCompile(expr string) *Pattern {
	p, err := Compile(expr)
	if err != nil {
		panic(err)
	}
	return p
}

func (p *Pattern) String() string { return p.re.String() }

// Literals reports the prefilter's texts, for tests and `flapmon rules`.
func (p *Pattern) Literals() []string {
	var out []string
	for _, l := range p.any {
		if l.fold {
			out = append(out, "(?i)"+l.s)
		} else {
			out = append(out, l.s)
		}
	}
	return out
}

// SubexpNames is regexp's.
func (p *Pattern) SubexpNames() []string { return p.re.SubexpNames() }

// MatchString reports whether s matches.
func (p *Pattern) MatchString(s string) bool {
	return p.May(s) && p.re.MatchString(s)
}

// FindStringSubmatch is regexp's, after the filter.
func (p *Pattern) FindStringSubmatch(s string) []string {
	if !p.May(s) {
		return nil
	}
	return p.re.FindStringSubmatch(s)
}

// Fields reports whether s matches and, when the pattern has named groups,
// their non-empty values. The capturing search, several times slower than
// a plain match, runs only on lines that match.
func (p *Pattern) Fields(s string) (map[string]string, bool) {
	if !p.MatchString(s) {
		return nil, false
	}
	if !p.names {
		return nil, true
	}
	m := p.re.FindStringSubmatch(s)
	f := map[string]string{}
	for i, n := range p.re.SubexpNames() {
		if n != "" && i < len(m) && m[i] != "" {
			f[n] = m[i]
		}
	}
	return f, true
}

// May reports whether s could match: false only when it lacks every
// required text.
func (p *Pattern) May(s string) bool {
	if p.any == nil || !Prefilter {
		return true
	}
	for _, l := range p.any {
		if l.fold {
			if containsFold(s, l.s) {
				return true
			}
		} else if strings.Contains(s, l.s) {
			return true
		}
	}
	// Unicode case folding puts two non-ASCII letters with ASCII ones: the
	// Kelvin sign with k and the long s with s. The ASCII search can't see
	// them, so text with either goes to the regex.
	return p.oddKS && (strings.Contains(s, kelvin) || strings.Contains(s, longS))
}

const kelvin, longS = "\u212a", "\u017f"

// required returns texts at least one of which every match of re contains.
// ok is false when there is no such set (re can match without fixed text).
func required(re *syntax.Regexp) ([]lit, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		fold := re.Flags&syntax.FoldCase != 0
		s := string(re.Rune)
		if fold {
			if !isASCII(s) {
				return nil, false
			}
			s = strings.ToLower(s)
		}
		return []lit{{s, fold}}, true
	case syntax.OpCapture, syntax.OpPlus:
		return required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return required(re.Sub[0])
		}
		return nil, false
	case syntax.OpConcat:
		// Any one part's requirement holds for the whole; take the best.
		var best []lit
		for _, sub := range re.Sub {
			if r, ok := required(sub); ok && better(r, best) {
				best = r
			}
		}
		return best, best != nil
	case syntax.OpAlternate:
		// Every branch needs a requirement; the whole needs one of them.
		var all []lit
		for _, sub := range re.Sub {
			r, ok := required(sub)
			if !ok {
				return nil, false
			}
			all = append(all, r...)
		}
		return all, true
	}
	return nil, false
}

// better prefers the set whose shortest text is longest, then fewer texts.
func better(a, b []lit) bool {
	if b == nil {
		return true
	}
	sa, sb := shortest(a), shortest(b)
	return sa > sb || sa == sb && len(a) < len(b)
}

func shortest(r []lit) int {
	n := -1
	for _, l := range r {
		if n < 0 || len(l.s) < n {
			n = len(l.s)
		}
	}
	return n
}

// containsFold reports whether s contains lower (lower-case ASCII),
// ignoring ASCII case.
func containsFold(s, lower string) bool {
	n := len(lower)
	if n == 0 {
		return true
	}
	c := lower[0]
	up := c
	if c >= 'a' && c <= 'z' {
		up = c - 'a' + 'A'
	}
	for i := 0; i+n <= len(s); {
		j := strings.IndexByte(s[i:len(s)-n+1], c)
		if up != c {
			if k := strings.IndexByte(s[i:len(s)-n+1], up); k >= 0 && (j < 0 || k < j) {
				j = k
			}
		}
		if j < 0 {
			return false
		}
		i += j
		if equalFold(s[i+1:i+n], lower[1:]) {
			return true
		}
		i++
	}
	return false
}

func equalFold(s, lower string) bool {
	for i := 0; i < len(lower); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
