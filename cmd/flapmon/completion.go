package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/learn"
)

// Shell completion is dynamic: the scripts `flapmon completion SHELL`
// prints hand the words typed so far to `flapmon __complete`, which answers
// from the command table and each command's own flags, so new commands and
// flags complete without regenerating anything, and alert ids come from
// the database.

// While introspecting, flags() records each command's FlagSet and parse()
// stops the command before it does anything.
var (
	introspecting bool
	lastFlags     *flag.FlagSet
	lastArgs      string
	errIntrospect = errors.New("introspecting")
)

// spec is what completion knows about a command.
type spec struct {
	name, summary, args string
	fs                  *flag.FlagSet
}

// specOf runs a command just far enough to see its flags.
func specOf(c command) spec {
	s := spec{name: c.name, summary: c.summary}
	if c.name == "completion" || strings.HasPrefix(c.name, "__") {
		return s
	}
	introspecting, lastFlags, lastArgs = true, nil, ""
	defer func() { introspecting = false }()
	// Commands without flags (config default, modules, version) just print.
	stdout := os.Stdout
	if devnull, err := os.Open(os.DevNull); err == nil {
		os.Stdout = devnull
		defer func() { os.Stdout = stdout; devnull.Close() }()
	}
	func() {
		defer func() { recover() }() // a command that can't run with no arguments has no flags to offer
		c.run(nil)
	}()
	s.fs, s.args = lastFlags, lastArgs
	return s
}

// flagValues are the values flags with a fixed set take.
func flagValues(cmd, name string) (vals []string, file bool) {
	switch name {
	case "o":
		return []string{"table", "json", "jsonl"}, false
	case "state":
		return []string{"open", "acked", "muted", "resolved"}, false
	case "kind":
		return []string{"anomaly", "config", "security"}, false
	case "severity", "min-severity":
		return []string{"low", "medium", "high", "critical"}, false
	case "by":
		return alertstore.StatKeys(), false
	case "format":
		if cmd == "distill" {
			return []string{"explain", "screen", "cases"}, false
		}
	case "config", "db", "cpuprofile", "chains", "noise", "spec":
		return nil, true
	}
	return nil, false
}

var labelValues = []string{"real", "false-positive", "expected", "duplicate"}

type candidate struct{ word, desc string }

// complete answers for the words after "flapmon"; the last is the one
// being completed (possibly empty). A lone ":file" asks the shell for its
// own file-name completion.
func complete(words []string) []candidate {
	if len(words) == 0 {
		words = []string{""}
	}
	cur, done := words[len(words)-1], words[:len(words)-1]
	var out []candidate
	add := func(w, d string) {
		if strings.HasPrefix(w, cur) && !slices.ContainsFunc(out, func(c candidate) bool { return c.word == w }) {
			out = append(out, candidate{w, d})
		}
	}
	// The command: the longest name that prefixes the words typed.
	var best *command
	n := 0
	for i := range commands {
		cw := strings.Fields(commands[i].name)
		if len(cw) <= len(done) && slices.Equal(cw, done[:len(cw)]) && len(cw) > n && !strings.HasPrefix(commands[i].name, "__") {
			best, n = &commands[i], len(cw)
		}
	}
	rest := done[n:]
	// Command words: the next word of every command the typed words begin
	// ("config" isn't a command, "config check" is).
	{
		for _, c := range commands {
			cw := strings.Fields(c.name)
			if strings.HasPrefix(c.name, "__") || len(cw) <= len(done) || !slices.Equal(cw[:len(done)], done) {
				continue
			}
			d := c.summary
			if len(cw) > len(done)+1 {
				d = ""
				for _, o := range commands {
					if o.name == strings.Join(cw[:len(done)+1], " ") {
						d = o.summary
					}
				}
			}
			add(cw[len(done)], d)
		}
	}
	if best == nil {
		return out
	}
	if best.name == "completion" {
		for _, sh := range []string{"bash", "zsh", "fish"} {
			add(sh, "")
		}
		return out
	}
	s := specOf(*best)
	if s.fs == nil {
		return out
	}
	// A value for the flag just typed?
	if len(rest) > 0 && strings.HasPrefix(rest[len(rest)-1], "-") && !strings.Contains(rest[len(rest)-1], "=") {
		name := strings.TrimLeft(rest[len(rest)-1], "-")
		if f := s.fs.Lookup(name); f != nil && !isBool(f) {
			vals, file := flagValues(best.name, name)
			if file {
				return []candidate{{":file", ""}}
			}
			for _, v := range vals {
				add(v, "")
			}
			return out
		}
	}
	if strings.HasPrefix(cur, "-") {
		s.fs.VisitAll(func(f *flag.Flag) {
			if len(f.Name) == 1 {
				add("-"+f.Name, f.Usage)
			} else {
				add("--"+f.Name, f.Usage)
			}
		})
		return out
	}
	// Positional arguments.
	pos := positionals(s.fs, rest)
	switch {
	case best.name == "alerts label" && len(pos) == 1:
		for _, v := range labelValues {
			add(v, "")
		}
	case strings.HasPrefix(s.args, "CLASS") && len(pos) == 0:
		for _, c := range learnNames(configArg(s.fs, rest), "") {
			add(c.word, c.desc)
		}
	case best.name == "learn mark" && len(pos) == 1:
		for _, m := range learn.Marks {
			add(m, "")
		}
	case best.name == "learn mark" || best.name == "learn forget":
		for _, c := range learnNames(configArg(s.fs, rest), pos[0]) {
			add(c.word, c.desc)
		}
	case strings.HasPrefix(s.args, "BOOT"):
		for _, c := range bootNames(configArg(s.fs, rest)) {
			add(c.word, c.desc)
		}
	case strings.HasPrefix(s.args, "ID") || strings.HasPrefix(best.summary, "ID"):
		for _, c := range alertIDs(s.fs, rest) {
			add(c.word, c.desc)
		}
	case (strings.Contains(unbracket(s.args), "FILE") || strings.Contains(unbracket(s.args), ".json")) && len(out) == 0:
		return []candidate{{":file", ""}}
	}
	return out
}

// unbracket drops the optional parts of a usage line ("[--config FILE]"),
// leaving the positional arguments.
func unbracket(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '[':
			depth++
		case r == ']' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isBool(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// positionals are the words that aren't flags or flag values.
func positionals(fs *flag.FlagSet, words []string) []string {
	var pos []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !strings.HasPrefix(w, "-") || w == "-" {
			pos = append(pos, w)
			continue
		}
		if f := fs.Lookup(strings.TrimLeft(w, "-")); f != nil && !isBool(f) && !strings.Contains(w, "=") {
			i++
		}
	}
	return pos
}

// configArg is the --config already typed, or its default.
func configArg(fs *flag.FlagSet, words []string) string {
	for i := 0; i+1 < len(words); i++ {
		if strings.TrimLeft(words[i], "-") == "config" {
			return words[i+1]
		}
	}
	return fs.Lookup("config").DefValue
}

// alertIDs lists recent open and acknowledged alerts, honouring any --db or
// --config already typed. Errors mean no candidates: completion stays quiet.
func alertIDs(fs *flag.FlagSet, words []string) []candidate {
	db := dbFlags{db: new(string), config: new(string)}
	*db.db = os.Getenv("FLAPMON_DB")
	if f := fs.Lookup("config"); f != nil {
		*db.config = f.DefValue
	}
	for i := 0; i+1 < len(words); i++ {
		switch strings.TrimLeft(words[i], "-") {
		case "db":
			*db.db = words[i+1]
		case "config":
			*db.config = words[i+1]
		}
	}
	s, err := db.open(false)
	if err != nil {
		return nil
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	alerts, err := s.Query(ctx, alertstore.Query{States: []event.State{event.Open, event.Acked}, Limit: 50})
	if err != nil {
		return nil
	}
	var out []candidate
	for _, a := range alerts {
		out = append(out, candidate{a.ID, a.Severity.String() + " " + clip(a.Summary, 70)})
	}
	return out
}

func cmdComplete(args []string) error {
	for _, c := range complete(args) {
		if c.desc == "" {
			fmt.Println(c.word)
		} else {
			fmt.Println(c.word + "\t" + strings.ReplaceAll(c.desc, "\n", " "))
		}
	}
	return nil
}

func cmdCompletion(args []string) error {
	fs := flags("completion", "bash|zsh|fish")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		fmt.Fprint(fs.Output(), `
Install:
  bash  flapmon completion bash > /etc/bash_completion.d/flapmon        (or source it from ~/.bashrc)
  zsh   flapmon completion zsh > "${fpath[1]}/_flapmon"                  (then restart zsh)
  fish  flapmon completion fish > ~/.config/fish/completions/flapmon.fish
`)
		return flag.ErrHelp
	}
	return writeCompletion(os.Stdout, pos[0])
}

func writeCompletion(w io.Writer, shell string) error {
	switch shell {
	case "bash":
		_, err := io.WriteString(w, bashCompletion)
		return err
	case "zsh":
		_, err := io.WriteString(w, zshCompletion)
		return err
	case "fish":
		_, err := io.WriteString(w, fishCompletion)
		return err
	}
	return fmt.Errorf("unknown shell %q (bash, zsh or fish)", shell)
}

const bashCompletion = `# bash completion for flapmon: flapmon completion bash
_flapmon() {
    local cur=${COMP_WORDS[COMP_CWORD]} out
    # Before IFS changes: bash 3.2 joins an array slice into one word after.
    local -a args=("${COMP_WORDS[@]:1:COMP_CWORD-1}")
    out=$(flapmon __complete "${args[@]}" "$cur" 2>/dev/null) || return
    if [[ $out == ":file" ]]; then
        compopt -o default 2>/dev/null || COMPREPLY=($(compgen -f -- "$cur"))
        return
    fi
    local IFS=$'\n'
    COMPREPLY=($(printf '%s\n' "$out" | cut -f1))
}
complete -F _flapmon flapmon
`

const zshCompletion = `#compdef flapmon
# zsh completion for flapmon: flapmon completion zsh > "${fpath[1]}/_flapmon"
_flapmon() {
    local -a lines words_done cands
    local line
    words_done=("${(@)words[2,CURRENT-1]}")
    lines=("${(@f)$(flapmon __complete "${words_done[@]}" "${words[CURRENT]}" 2>/dev/null)}")
    if [[ ${lines[1]} == ":file" ]]; then
        _files
        return
    fi
    for line in "${lines[@]}"; do
        [[ -z $line ]] && continue
        if [[ $line == *$'\t'* ]]; then
            cands+=("${${line%%$'\t'*}//:/\\:}:${line#*$'\t'}")
        else
            cands+=("${line//:/\\:}")
        fi
    done
    _describe -t flapmon 'flapmon' cands
}
if [[ $zsh_eval_context[-1] == loadautofunc ]]; then
    _flapmon "$@"
else
    compdef _flapmon flapmon
fi
`

const fishCompletion = `# fish completion for flapmon: flapmon completion fish > ~/.config/fish/completions/flapmon.fish
function __flapmon_complete
    set -l words (commandline -opc)
    set -e words[1]
    set -l out (flapmon __complete $words (commandline -ct) 2>/dev/null)
    if test "$out" = ":file"
        __fish_complete_path (commandline -ct)
        return
    end
    printf '%s\n' $out
end
complete -c flapmon -f -a '(__flapmon_complete)'
`
