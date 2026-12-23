package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/pipeline"
)

func cmdRisk(args []string) error {
	fs := flags("risk", "[--config FILE] [--hours 24] [--all]")
	cfgPath := configFlag(fs)
	hours := fs.Int("hours", 24, "hours of heat map, newest on the right (at most 48)")
	all := fs.Bool("all", false, "include users whose findings have left the window")
	out := outputFlag(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	path := filepath.Join(cfg.StateDir, "risk.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("no risk scores yet (is the daemon running? it writes %s every minute): %w", path, err)
	}
	var rf pipeline.RiskFile
	if err := json.Unmarshal(b, &rf); err != nil {
		return err
	}
	*hours = min(max(*hours, 1), 48)
	var users = rf.Users[:0]
	for _, u := range rf.Users {
		if len(u.Hours) > *hours {
			u.Hours = u.Hours[len(u.Hours)-*hours:]
		}
		if *all || u.Score > 0 {
			users = append(users, u)
		}
	}
	if format(*out) != "table" {
		rf.Users = users
		return writeJSON(rf, *out)
	}
	if age := time.Since(rf.Time); age > 3*time.Minute {
		fmt.Printf("warning: scores are %s old; the daemon may not be running\n", age.Round(time.Second))
	}
	if len(users) == 0 {
		fmt.Println("no user has security findings in the window")
		return nil
	}
	med, high := rf.Levels["medium"], rf.Levels["high"]
	fmt.Printf("Risk per user: score over the window, and points added per hour (last %dh, newest right)\n", *hours)
	fmt.Printf("  %s none  %s <3  %s <%.0f  %s <%.0f  %s ≥%.0f points;  * sensitive node\n\n",
		shade(0, med, high), shade(1, med, high), shade(5, med, high), med, shade(med, med, high), high, shade(high, med, high), high)
	nameW := 5
	for _, u := range users {
		nameW = max(nameW, utf8.RuneCountInString(u.Actor))
	}
	axis := fmt.Sprintf("%-*s", *hours, fmt.Sprintf("-%dh", *hours))
	axis = axis[:len(axis)-3] + "now"
	fmt.Printf("%-*s  %5s  %-8s  %s  %8s  %-22s  %s\n", nameW, "USER", "SCORE", "LEVEL", axis, "FINDINGS", "NODES", "WHAT")
	for _, u := range users {
		var heat strings.Builder
		for _, h := range u.Hours {
			heat.WriteString(shade(h, med, high))
		}
		lv := "-"
		if l, err := event.ParseLevel(u.Level); err == nil && u.Level != "" {
			lv = sevColor(l)
		}
		if !color() || lv == "-" {
			lv = fmt.Sprintf("%-8s", lv)
		}
		var nodes []string
		for _, n := range u.Nodes {
			for _, s := range u.Sensitive {
				if s == n {
					n += "*"
				}
			}
			nodes = append(nodes, n)
		}
		var what []string
		for _, d := range u.Detectors {
			w := strings.TrimPrefix(d.Name, "rule:")
			if d.Count > 1 {
				w += fmt.Sprintf("×%d", d.Count)
			}
			what = append(what, w)
		}
		fmt.Printf("%-*s  %5.0f  %s  %s  %8d  %-22s  %s\n", nameW, u.Actor, u.Score, lv, heat.String(), u.Findings,
			clip(strings.Join(nodes, ","), 22), clip(strings.Join(what, ", "), 80))
	}
	return nil
}

// shade draws one hour of the heat map.
func shade(v, medium, high float64) string {
	ch, code := "·", "2"
	switch {
	case v <= 0:
	case v < 3:
		ch, code = "░", "33"
	case v < medium:
		ch, code = "▒", "33"
	case v < high:
		ch, code = "▓", "31"
	default:
		ch, code = "█", "1;31"
	}
	if !color() {
		return ch
	}
	return "\x1b[" + code + "m" + ch + "\x1b[0m"
}
