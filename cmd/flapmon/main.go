// Command flapmon is Flapmon: a local, AI-assisted log watcher for HPC
// clusters. One binary runs the daemon, replays old logs, and queries and
// manages alerts.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

var version = "dev"

type command struct {
	name    string
	summary string
	run     func(args []string) error
	group   string
}

var commands []command

func init() {
	commands = []command{
		{"run", "run the daemon: ingest, detect, triage, store and deliver alerts", cmdRun, "Daemon"},
		{"status", "show the running daemon's counters", cmdStatus, "Daemon"},
		{"replay", "FILE... — run log files through the pipeline offline and list the alerts", cmdReplay, "Daemon"},

		{"alerts", "list alerts (open and acked by default; see --help for filters)", cmdAlertsList, "Alerts"},
		{"alerts show", "ID — one alert in full: verdict, nodes, evidence, context, notes", cmdAlertsShow, "Alerts"},
		{"alerts search", "TEXT — full-text search over summaries and explanations", cmdAlertsSearch, "Alerts"},
		{"alerts tail", "follow alert changes as they happen", cmdAlertsTail, "Alerts"},
		{"alerts stats", "count alerts by detector, node, kind, severity, state, day or hour", cmdAlertsStats, "Alerts"},
		{"alerts ack", "ID... [-m TEXT] — acknowledge: seen, being handled", cmdAlertsAck, "Alerts"},
		{"alerts resolve", "ID... [-m TEXT] — close; a recurrence opens a new alert", cmdAlertsResolve, "Alerts"},
		{"alerts reopen", "ID... [-m TEXT] — reopen an acked, muted or resolved alert", cmdAlertsReopen, "Alerts"},
		{"alerts label", "ID LABEL [-m TEXT] — record a verdict (real, false-positive, …) for tuning", cmdAlertsLabel, "Alerts"},
		{"alerts mute", "ID | --detector/--node/--kind/--fingerprint GLOB — silence for --for DURATION", cmdAlertsMute, "Alerts"},
		{"alerts mutes", "list active mutes (--all includes expired)", cmdAlertsMutes, "Alerts"},
		{"alerts unmute", "MUTE_ID — remove a mute", cmdAlertsUnmute, "Alerts"},
		{"alerts export", "write alerts as JSON lines (--since 30d)", cmdAlertsExport, "Alerts"},
		{"risk", "each user's running risk from security findings, as a heat map by hour (--hours 24)", cmdRisk, "Alerts"},
		{"alerts incidents", "groups of related alerts (one rule on many nodes, one job, one switch)", cmdAlertsIncidents, "Alerts"},
		{"alerts accuracy", "score each model's verdicts against the admins' labels", cmdAlertsAccuracy, "Alerts"},

		{"learn", "what each class of node normally does when it boots, learned from its boots", cmdLearn, "Baselines"},
		{"learn show", "CLASS — a class's baseline: what's odd in it, marks, notes (--all: everything)", cmdLearnShow, "Baselines"},
		{"learn boots", "recent boots and how each differed from its baseline", cmdLearnBoots, "Baselines"},
		{"learn boot", "BOOT — one boot's differences in full", cmdLearnBoot, "Baselines"},
		{"learn edit", "CLASS — change marks and notes in an editor", cmdLearnEdit, "Baselines"},
		{"learn mark", "CLASS MARK ITEM... [-m NOTE] — expected, required, watch or auto", cmdLearnMark, "Baselines"},
		{"learn note", "CLASS TEXT — tell the model something about a class", cmdLearnNote, "Baselines"},
		{"learn forget", "CLASS ITEM... | CLASS --all — drop what was learned", cmdLearnForget, "Baselines"},
		{"learn exclude", "BOOT... — take bad boots out of the baseline", setLearned("learn exclude", false), "Baselines"},
		{"learn include", "BOOT... — put boots into the baseline", setLearned("learn include", true), "Baselines"},
		{"learn freeze", "CLASS — stop learning; keep comparing", setFrozen("learn freeze", true), "Baselines"},
		{"learn thaw", "CLASS — learn from new boots again", setFrozen("learn thaw", false), "Baselines"},
		{"learn export", "CLASS — print the baseline as an editable sheet", cmdLearnExport, "Baselines"},
		{"learn import", "FILE|- — apply an edited sheet", cmdLearnImport, "Baselines"},

		{"ask", "QUESTION... — ask the model about alerts and recent logs (read-only tools)", cmdAsk, "Assistant"},
		{"digest", "a shift-handover summary of recent incidents (--since 24h)", cmdDigest, "Assistant"},
		{"mcp", "serve alerts, incidents and recent logs to an AI assistant over MCP (stdio, read-only)", cmdMCP, "Assistant"},

		{"eval", "CASES.jsonl — compare the triage models on labelled findings (one model at a time)", cmdEval, "Setup"},
		{"eval gen", "write new prompt-injection test cases with a model (-n 20 -o FILE)", cmdEvalGen, "Setup"},
		{"distill", "export reviewed alerts as fine-tuning or eval data (--format explain|screen|cases)", cmdDistill, "Setup"},
		{"rules", "list the rules the rules detector would load", cmdRules, "Setup"},
		{"config default", "print the default configuration", cmdConfigDefault, "Setup"},
		{"config check", "load the configuration and build every module, without running", cmdConfigCheck, "Setup"},
		{"modules", "list the source, detector and sink types this binary has", cmdModules, "Setup"},
		{"completion", "bash|zsh|fish — print a shell completion script", cmdCompletion, "Setup"},
		{"__complete", "", cmdComplete, ""},
		{"version", "print the version", func([]string) error { fmt.Println("flapmon", version); return nil }, ""},
	}
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(os.Stdout)
		return
	}
	// Longest command name that prefixes the arguments wins ("alerts show"
	// over "alerts").
	var best *command
	bestLen := 0
	for i := range commands {
		words := strings.Fields(commands[i].name)
		if len(words) <= len(args) && slices.Equal(words, args[:len(words)]) && len(words) > bestLen {
			best, bestLen = &commands[i], len(words)
		}
	}
	if best == nil {
		fmt.Fprintf(os.Stderr, "flapmon: unknown command %q\n\n", strings.Join(args, " "))
		usage(os.Stderr)
		os.Exit(2)
	}
	if err := best.run(args[bestLen:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "flapmon:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "flapmon — a local, AI-assisted log watcher for HPC clusters")
	fmt.Fprintln(w, "\nUsage: flapmon COMMAND [flags]   (flapmon COMMAND --help for flags)")
	var groups []string
	for _, c := range commands {
		if c.group != "" && !slices.Contains(groups, c.group) {
			groups = append(groups, c.group)
		}
	}
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s:\n", g)
		for _, c := range commands {
			if c.group == g {
				fmt.Fprintf(w, "  %-16s %s\n", c.name, c.summary)
			}
		}
	}
	fmt.Fprintln(w)
}

// flags builds a FlagSet whose usage line names the command.
func flags(name, args string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: flapmon %s %s\n\n", name, args)
		fs.PrintDefaults()
	}
	if introspecting {
		lastFlags, lastArgs = fs, args
	}
	return fs
}

// parse parses flags that may come before or after positional arguments
// ("alerts ack ID -m text").
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	if introspecting {
		return nil, errIntrospect // shell completion only wanted the flags
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}
