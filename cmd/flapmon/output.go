package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

func outputFlag(fs *flag.FlagSet) *string {
	return fs.String("o", "", "output: table, json or jsonl (default table on a terminal, json otherwise)")
}

func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// format resolves the -o default: tables for people, JSON for pipes.
func format(o string) string {
	switch o {
	case "table", "json", "jsonl":
		return o
	case "":
		if isTerminal() {
			return "table"
		}
		return "json"
	}
	fmt.Fprintf(os.Stderr, "flapmon: unknown output %q, using json\n", o)
	return "json"
}

func writeJSON(v any, o string) error {
	enc := json.NewEncoder(os.Stdout)
	if format(o) == "jsonl" {
		// One document per line; lists become one line per element.
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		var list []json.RawMessage
		if json.Unmarshal(b, &list) == nil {
			for _, item := range list {
				fmt.Println(string(item))
			}
			return nil
		}
		return enc.Encode(v)
	}
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

type table struct{ w *tabwriter.Writer }

func newTable(head ...string) *table {
	t := &table{w: tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)}
	t.row(head...)
	return t
}

func (t *table) row(cells ...string) { fmt.Fprintln(t.w, strings.Join(cells, "\t")) }
func (t *table) flush()              { t.w.Flush() }

func color() bool { return isTerminal() && os.Getenv("NO_COLOR") == "" }

func sevColor(l event.Level) string {
	s := l.String()
	if !color() {
		return s
	}
	code := map[event.Level]string{event.Low: "2", event.Medium: "33", event.High: "31", event.Critical: "1;31"}[l]
	if code == "" {
		return s
	}
	// Pad before colouring so columns still line up.
	return "\x1b[" + code + "m" + fmt.Sprintf("%-8s", s) + "\x1b[0m"
}

func shortID(id string) string {
	if len(id) > 14 {
		return id[:14]
	}
	return id
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < 0:
		return t.Local().Format("15:04:05")
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return t.Local().Format("2006-01-02")
}

func nodesCell(nodes []string, n int) string {
	if len(nodes) == 0 {
		return "-"
	}
	if len(nodes) <= n {
		return strings.Join(nodes, ",")
	}
	return strings.Join(nodes[:n], ",") + fmt.Sprintf(",+%d", len(nodes)-n)
}

func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

func printAlerts(alerts []event.Alert, o string) error {
	if format(o) != "table" {
		return writeJSON(alerts, o)
	}
	if len(alerts) == 0 {
		fmt.Println("no alerts")
		return nil
	}
	t := newTable("ID", "LAST SEEN", "SEVERITY", "STATE", "KIND", "COUNT", "NODES", "SUMMARY")
	for _, a := range alerts {
		sev := a.Severity.String()
		if a.SeveritySource == "model" {
			sev += "*"
		}
		if a.Review == event.ReviewPending {
			sev += " …"
		}
		t.row(shortID(a.ID), ago(a.LastSeen), sev, string(a.State), string(a.Kind), fmt.Sprint(a.Count), nodesCell(a.Nodes, 3), clip(a.Summary, 90))
	}
	t.flush()
	if slices.ContainsFunc(alerts, func(a event.Alert) bool { return a.SeveritySource == "model" }) {
		fmt.Println("\n* severity raised by the model (advisory)")
	}
	if slices.ContainsFunc(alerts, func(a event.Alert) bool { return a.Review == event.ReviewPending }) {
		fmt.Println("… waiting for the model's review")
	}
	return nil
}

func showAlert(a event.Alert) {
	field := func(k, v string) {
		if v != "" {
			fmt.Printf("%-13s %s\n", k+":", v)
		}
	}
	fmt.Printf("%s  %s\n\n", a.ID, a.Summary)
	field("State", string(a.State))
	field("Severity", fmt.Sprintf("%s (from %s)", a.Severity, a.SeveritySource))
	field("Kind", string(a.Kind))
	field("Detector", a.Detector)
	field("Seen", fmt.Sprintf("%s → %s, %d times", a.FirstSeen.Local().Format("2006-01-02 15:04:05"), a.LastSeen.Local().Format("2006-01-02 15:04:05"), a.Count))
	field("Nodes", nodesCell(a.Nodes, 20))
	if a.Finding != nil && len(a.Finding.Labels) > 0 {
		var l []string
		for k, v := range a.Finding.Labels {
			l = append(l, k+"="+v)
		}
		field("Labels", strings.Join(sortStrings(l), " "))
	}
	field("Fingerprint", a.Fingerprint)
	if a.Incident != "" && a.Incident != a.ID {
		field("Incident", a.Incident+"  (flapmon alerts --incident "+shortID(a.Incident)+")")
	}
	field("Runbook", a.Runbook)
	switch a.Review {
	case event.ReviewPending:
		field("Review", "waiting for the model")
	case event.ReviewFailed, event.ReviewSkipped:
		field("Review", a.Review+" (stored with the detector's severity)")
	}
	if v := a.Verdict; v != nil {
		fmt.Println()
		if v.ScreenModel != "" {
			field("Screen", fmt.Sprintf("%.2f probability it needs attention (%s)", v.Screen, v.ScreenModel))
		}
		if v.Model != "" {
			fmt.Printf("Model review (%s, advisory):\n", v.Model)
			field("  Severity", v.Severity.String())
			field("  Explanation", v.Explanation)
			field("  Cause", v.LikelyCause)
			field("  Action", v.SuggestedAction)
			if v.FalsePositive {
				field("  Note", "the model thinks this is routine (false positive)")
			}
		}
		if v.Injection {
			field("  Injection", "log text looks addressed to the model"+map[bool]string{true: ": \"" + v.InjectionMatch + "\"", false: ""}[v.InjectionMatch != ""])
		}
		if len(v.Escalated) > 0 {
			field("  Second look", fmt.Sprintf("%s (%s)", v.ReviewModel, strings.Join(v.Escalated, ", ")))
		}
		for _, s := range v.Steps {
			field("  Looked up", s)
		}
		if v.Group > 1 {
			field("  Grouped", fmt.Sprintf("reviewed together with %d related alerts", v.Group-1))
		}
		if v.History > 0 {
			field("  History", fmt.Sprintf("shown %d similar past alerts", v.History))
		}
		for _, sv := range v.Shadow {
			res := fmt.Sprintf("%s, false positive %v, %dms", sv.Severity, sv.FalsePositive, sv.Millis)
			if sv.Error != "" {
				res = "error: " + sv.Error
			}
			field("  Shadow", sv.Model+": "+res)
		}
	}
	var ev, ctx []event.Event
	for _, e := range a.Evidence {
		if e.Get("flapmon.role") == "context" {
			ctx = append(ctx, e)
		} else {
			ev = append(ev, e)
		}
	}
	printEvents := func(title string, es []event.Event) {
		if len(es) == 0 {
			return
		}
		fmt.Printf("\n%s:\n", title)
		for _, e := range es {
			fmt.Printf("  %s %s %s: %s\n", e.Time.Local().Format("Jan 02 15:04:05"), e.Node, nz(e.App), e.Message)
		}
	}
	printEvents("Evidence", ev)
	printEvents("Context (nearby lines from the ring)", ctx)
	if len(a.Notes) > 0 {
		fmt.Println("\nNotes:")
		for _, n := range a.Notes {
			fmt.Printf("  %s %s %s %s\n", n.Time.Local().Format("2006-01-02 15:04"), n.Actor, n.Action, n.Text)
		}
	}
}

func nz(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func sortStrings(s []string) []string {
	slices.Sort(s)
	return s
}
