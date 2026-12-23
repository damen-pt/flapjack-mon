package match

import (
	"regexp"
	"slices"
	"testing"
)

func TestRequiredLiterals(t *testing.T) {
	for expr, want := range map[string][]string{
		`Out of memory: Kill(?:ed)? process \d+ \((?P<p>[^)]+)\)|oom-kill:.*task=(?P<t>[^,]+)`: {"Out of memory: Kill", "oom-kill:"},
		`(?P<process>[^\s\[]+)\[\d+\]: segfault at`:                                            {"]: segfault at"},
		`(?i)kernel panic|^BUG: |soft lockup`:                                                  {"(?i)kernel panic", "(?i)bug: ", "(?i)soft lockup"},
		`avc:\s+denied\s+\{ (?P<perm>[^}]+) \}`:                                                {"denied"},
		`Accepted (\S+) for (\S+) from`:                                                        {"Accepted "},
		`(?:ab)+cdef`:                                                                          {"cdef"},
		`x(?:abc){2,}y`:                                                                        {"abc"},
		`\d+ errors`:                                                                           {" errors"},
		`foo|\d+`:                                                                              nil, // a branch needs no text
		`(?:hello)?world`:                                                                      {"world"},
		`.*`:                                                                                   nil,
		`ab`:                                                                                   nil, // too short to bother
		`(?i)straße`:                                                                           nil, // non-ASCII under (?i)
	} {
		got := MustCompile(expr).Literals()
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", expr, got, want)
		}
	}
}

func TestContainsFold(t *testing.T) {
	for _, c := range []struct {
		s, lit string
		want   bool
	}{
		{"Kernel PANIC - not syncing", "kernel panic", true},
		{"kernel panix", "kernel panic", false},
		{"xxBUG: at", "bug: ", true},
		{"bu", "bug", false},
		{"", "a", false},
		{"ABC", "abc", true},
		{"aaab", "aab", true},
	} {
		if got := containsFold(c.s, c.lit); got != c.want {
			t.Errorf("containsFold(%q, %q) = %v", c.s, c.lit, got)
		}
	}
}

// The filter must never change a result. Case folding is the subtle part:
// (?i)k also matches the Kelvin sign, (?i)s the long s.
func TestSameAsRegexp(t *testing.T) {
	exprs := []string{`(?i)kernel panic`, `(?i)task \S+ blocked`, `Failed password for (\S+)`, `(?i)ss`}
	lines := []string{"kernel panic", "KERNEL PANIC", "Kernel panic", "tasK x blocked", "ſſ", "Sſ", "kernel pänic", "größe ss",
		"Failed password for root", "failed password for root", "nothing"}
	for _, e := range exprs {
		re, p := regexp.MustCompile(e), MustCompile(e)
		for _, l := range lines {
			if re.MatchString(l) != p.MatchString(l) {
				t.Errorf("%s on %q: regexp %v, filtered %v", e, l, re.MatchString(l), p.MatchString(l))
			}
		}
	}
}

// Non-ASCII text without the Kelvin sign or the long s is still filtered.
func TestNonASCIIFiltered(t *testing.T) {
	p := MustCompile(`(?i)kernel panic`)
	if p.May("Größe: 3 – ok ✓") {
		t.Error("non-ASCII line without k/s folds passed the filter")
	}
	if !p.May("\u212aernel panic") {
		t.Error("Kelvin sign line filtered")
	}
	if MustCompile(`(?i)bug: `).May("\u212a ✓") {
		t.Error("a lit without k or s needn't look for the Kelvin sign")
	}
}

func FuzzSameAsRegexp(f *testing.F) {
	exprs := []string{`(?i)kernel panic|^BUG: |soft lockup`, `Out of memory: Kill(?:ed)? process \d+`, `(?:ab)+cdef|x{2,}yz`, `(?i)s[ks]+`}
	for _, s := range []string{"kernel PANIC", "BUG: x", "abcdef", "xxyz", "sK", "Out of memory: Killed process 4", "Kernel panic", "ſK", "ümlaut bug: x"} {
		f.Add(s)
	}
	pats := make([]*Pattern, len(exprs))
	res := make([]*regexp.Regexp, len(exprs))
	for i, e := range exprs {
		pats[i], res[i] = MustCompile(e), regexp.MustCompile(e)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for i := range exprs {
			if res[i].MatchString(s) != pats[i].MatchString(s) {
				t.Fatalf("%s on %q", exprs[i], s)
			}
		}
	})
}

var line = "Dec 17 09:59:58 r01n05 sshd[4121]: pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)"

func BenchmarkMiss(b *testing.B) {
	re, p := regexp.MustCompile(`Out of memory: Kill(?:ed)? process \d+ \((?P<p>[^)]+)\)|oom-kill:.*task=(?P<t>[^,]+)`), MustCompile(`Out of memory: Kill(?:ed)? process \d+ \((?P<p>[^)]+)\)|oom-kill:.*task=(?P<t>[^,]+)`)
	b.Run("regexp", func(b *testing.B) {
		for range b.N {
			re.FindStringSubmatch(line)
		}
	})
	b.Run("filtered", func(b *testing.B) {
		for range b.N {
			p.Fields(line)
		}
	})
}
