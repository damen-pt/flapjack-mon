package main

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/learn"
)

// openLearn opens the baselines beside the daemon and returns the settings
// that decide what they mean.
func openLearn(cfgPath string, write bool) (*learn.Store, learn.Config, error) {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, learn.Config{}, err
	}
	lc, err := cfg.Learn.WithDefaults()
	if err != nil {
		return nil, lc, err
	}
	path := learn.Path(cfg.StateDir)
	s, err := learn.OpenStore(path, !write)
	if errors.Is(err, os.ErrNotExist) {
		return nil, lc, fmt.Errorf("no baselines at %s yet (has the daemon run with learning on?)", path)
	}
	return s, lc, err
}

// learnCmd parses a learn command that needs at least min arguments and
// runs it with the store open.
func learnCmd(fs *flag.FlagSet, args []string, min int, write bool, fn func(s *learn.Store, lc learn.Config, pos []string) error) error {
	cfgPath := configFlag(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < min {
		fs.Usage()
		return flag.ErrHelp
	}
	s, lc, err := openLearn(*cfgPath, write)
	if err != nil {
		return err
	}
	defer s.Close()
	return fn(s, lc, pos)
}

func profileOf(s *learn.Store, class string, lc learn.Config) (*learn.Profile, error) {
	if err := s.Known(class); err != nil {
		return nil, err
	}
	return s.Profile(class, lc)
}

func cmdLearn(args []string) error {
	fs := flags("learn", "[-o table|json]")
	out := outputFlag(fs)
	return learnCmd(fs, args, 0, false, func(s *learn.Store, lc learn.Config, pos []string) error {
		if len(pos) > 0 {
			return fmt.Errorf("unknown learn command %q (see flapmon help)", pos[0])
		}
		classes, err := s.Classes()
		if err != nil {
			return err
		}
		profiles := []*learn.Profile{}
		for _, c := range classes {
			p, err := s.Profile(c, lc)
			if err != nil {
				return err
			}
			profiles = append(profiles, p)
		}
		if format(*out) != "table" {
			return writeJSON(profiles, *out)
		}
		if len(profiles) == 0 {
			fmt.Println("nothing learned yet: baselines grow as nodes boot")
			return nil
		}
		t := newTable("CLASS", "STATE", "BOOTS", "NODES", "NORMAL", "RARE", "MARKED", "STARTUP", "LAST BOOT")
		for _, p := range profiles {
			normal, rare, marked := 0, 0, 0
			for _, it := range p.Items {
				if it.Status == learn.StatusRare {
					rare++
				} else {
					normal++
				}
				if it.Mark != learn.Auto {
					marked++
				}
			}
			state := p.State()
			if state == "learning" {
				state = fmt.Sprintf("learning (%d of %d)", p.Boots, p.MinBoots)
			}
			t.row(p.Class, state, fmt.Sprint(p.Boots), fmt.Sprint(len(p.Nodes)), fmt.Sprint(normal), fmt.Sprint(rare), fmt.Sprint(marked), seconds(p.Startup), when(p.LastBoot))
		}
		t.flush()
		return nil
	})
}

func seconds(s float64) string {
	if s == 0 {
		return "-"
	}
	return time.Duration(s * float64(time.Second)).Round(time.Second).String()
}

func when(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return ago(t)
}

func itemRow(t *table, p *learn.Profile, it *learn.Item) {
	text := it.Text
	if it.App != "" && !strings.HasPrefix(it.ID, "unit:") {
		text = it.App + ": " + text
	}
	if it.Note != "" {
		text = clip(text, 70) + "  (" + it.Note + ")"
	}
	t.row(cmp.Or(it.Mark, it.Status), fmt.Sprintf("%d/%d", it.Boots, p.Boots), cmp.Or(it.Severity, "-"), it.ID, clip(text, 140))
}

func cmdLearnShow(args []string) error {
	fs := flags("learn show", "CLASS [--all]")
	all := fs.Bool("all", false, "every item, not only those worth a look")
	out := outputFlag(fs)
	return learnCmd(fs, args, 1, false, func(s *learn.Store, lc learn.Config, pos []string) error {
		p, err := profileOf(s, pos[0], lc)
		if err != nil {
			return err
		}
		if format(*out) != "table" {
			return writeJSON(p, *out)
		}
		fmt.Printf("%s: %s, from %d boots of %s\n", p.Class, p.State(), p.Boots, nodesCell(p.Nodes, 8))
		if !p.Ready && !p.Frozen {
			fmt.Printf("  boots are compared with it after %d more\n", p.MinBoots-p.Boots)
		}
		if p.Startup > 0 {
			fmt.Printf("  startup usually takes %s, at most %s so far\n", seconds(p.Startup), seconds(p.Slowest))
		}
		if p.Notes != "" {
			fmt.Printf("  notes:\n    %s\n", strings.ReplaceAll(p.Notes, "\n", "\n    "))
		}
		if *all {
			fmt.Println()
			t := newTable("STATUS", "BOOTS", "SEVERITY", "ITEM", "TEXT")
			for _, it := range p.Items {
				itemRow(t, p, it)
			}
			t.flush()
			return nil
		}
		shown := 0
		list := func(title string, pick func(*learn.Item) bool) {
			var its []*learn.Item
			for _, it := range p.Items {
				if pick(it) {
					its = append(its, it)
				}
			}
			if len(its) == 0 {
				return
			}
			shown += len(its)
			fmt.Printf("\n%s:\n", title)
			t := newTable("STATUS", "BOOTS", "SEVERITY", "ITEM", "TEXT")
			for _, it := range its {
				itemRow(t, p, it)
			}
			t.flush()
		}
		auto := func(it *learn.Item) bool { return it.Mark == learn.Auto }
		isRule := func(it *learn.Item) bool { return strings.HasPrefix(it.ID, "rule:") }
		list("Marked by an admin", func(it *learn.Item) bool { return !auto(it) || it.Note != "" })
		list("Rules that match during boots (still alerting; mark expected to stop)", func(it *learn.Item) bool { return auto(it) && isRule(it) })
		list("Errors learned as normal (mark watch if they aren't)", func(it *learn.Item) bool {
			return auto(it) && !isRule(it) && it.Status != learn.StatusRare && it.IsError()
		})
		list("Rare (reported when they appear)", func(it *learn.Item) bool { return auto(it) && !isRule(it) && it.Status == learn.StatusRare })
		fmt.Printf("\n%d other items look normal (--all lists them; flapmon learn edit %s changes them)\n", len(p.Items)-shown, p.Class)
		return nil
	})
}

func verdictOf(b learn.Boot) string {
	if !b.Report.Empty() {
		return b.Report.Summary()
	}
	return "nothing unusual"
}

func cmdLearnBoots(args []string) error {
	fs := flags("learn boots", "[--class GLOB] [--node GLOB] [--limit N]")
	class := fs.String("class", "", "only this class (glob)")
	node := fs.String("node", "", "only this node (glob)")
	limit := fs.Int("limit", 50, "maximum boots")
	out := outputFlag(fs)
	return learnCmd(fs, args, 0, false, func(s *learn.Store, _ learn.Config, _ []string) error {
		bs, err := s.Boots(*class, *node, *limit)
		if err != nil {
			return err
		}
		if format(*out) != "table" {
			if bs == nil {
				bs = []learn.Boot{}
			}
			return writeJSON(bs, *out)
		}
		if len(bs) == 0 {
			fmt.Println("no boots")
			return nil
		}
		t := newTable("BOOT", "STARTED", "NODE", "CLASS", "STATE", "STARTUP", "LEARNED", "HELD", "DIFFERENCES")
		for _, b := range bs {
			t.row(shortID(b.ID), ago(b.Start), b.Node, b.Class, b.State, seconds(b.Startup), map[bool]string{true: "yes", false: "no"}[b.Learned], fmt.Sprint(b.Held), clip(verdictOf(b), 90))
		}
		t.flush()
		return nil
	})
}

func cmdLearnBoot(args []string) error {
	fs := flags("learn boot", "BOOT")
	out := outputFlag(fs)
	return learnCmd(fs, args, 1, false, func(s *learn.Store, _ learn.Config, pos []string) error {
		b, err := s.Boot(pos[0])
		if err != nil {
			return err
		}
		if format(*out) != "table" {
			return writeJSON(b, *out)
		}
		fmt.Printf("%s  %s (%s) at %s\n", b.ID, b.Node, b.Class, b.Start.Local().Format("2006-01-02 15:04:05"))
		fmt.Printf("  %s, startup %s, %d lines, %d items, %d findings held, learned: %v\n", b.State, seconds(b.Startup), b.Lines, len(b.Items), b.Held, b.Learned)
		if b.Report.Empty() {
			fmt.Println("  nothing unusual")
			return nil
		}
		if b.Report.Unfinished {
			fmt.Println("  it never finished starting")
		}
		if b.Report.Slow > 0 {
			fmt.Printf("  slow: startup usually takes %s\n", seconds(b.Report.Slow))
		}
		for _, g := range []struct {
			title string
			ds    []learn.Diff
		}{{"New", b.Report.New}, {"Missing", b.Report.Missing}} {
			if len(g.ds) == 0 {
				continue
			}
			fmt.Printf("\n%s:\n", g.title)
			t := newTable("SEVERITY", "ITEM", "WHY", "TEXT")
			for _, d := range g.ds {
				t.row(cmp.Or(d.Severity, "-"), d.ID, d.Why, clip(d.Text, 120))
			}
			t.flush()
		}
		return nil
	})
}

func cmdLearnMark(args []string) error {
	fs := flags("learn mark", "CLASS expected|required|watch|auto ITEM... [-m NOTE]")
	note := fs.String("m", "", "why; given to the model with the item's alerts")
	return learnCmd(fs, args, 3, true, func(s *learn.Store, lc learn.Config, pos []string) error {
		p, err := profileOf(s, pos[0], lc)
		if err != nil {
			return err
		}
		mark, err := learn.ParseMark(pos[1])
		if err != nil {
			return err
		}
		var edits []learn.Edit
		for _, arg := range pos[2:] {
			ids, err := p.Match(arg)
			// A unit or rule may be marked before any boot has shown it.
			if errors.Is(err, learn.ErrNotFound) && !strings.ContainsAny(arg, "*?[ ") && (strings.HasPrefix(arg, "unit:") || strings.HasPrefix(arg, "rule:")) {
				fmt.Fprintf(os.Stderr, "flapmon: no %s boot has had %s yet; marking it anyway\n", p.Class, arg)
				ids, err = []string{arg}, nil
			}
			if err != nil {
				return err
			}
			for _, id := range ids {
				e := learn.Edit{ID: id, Mark: mark, Note: oneLine(*note)}
				if it := p.Item(id); it != nil && *note == "" {
					e.Note = it.Note
				}
				edits = append(edits, e)
			}
		}
		if err := s.Change(p.Class, edits, nil, nil, actor()); err != nil {
			return err
		}
		for _, e := range edits {
			fmt.Printf("%s: %s is %s\n", p.Class, e.ID, pos[1])
		}
		return nil
	})
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func cmdLearnForget(args []string) error {
	fs := flags("learn forget", "CLASS ITEM... | CLASS --all")
	all := fs.Bool("all", false, "forget every boot of the class; marks and notes stay")
	return learnCmd(fs, args, 1, true, func(s *learn.Store, lc learn.Config, pos []string) error {
		if *all == (len(pos) > 1) {
			return errors.New("name the items to forget, or --all")
		}
		if *all {
			if err := s.Reset(pos[0]); err != nil {
				return err
			}
			fmt.Printf("%s: starting over; marks and notes kept\n", pos[0])
			return nil
		}
		p, err := profileOf(s, pos[0], lc)
		if err != nil {
			return err
		}
		var edits []learn.Edit
		for _, arg := range pos[1:] {
			ids, err := p.Match(arg)
			if err != nil {
				return err
			}
			for _, id := range ids {
				edits = append(edits, learn.Edit{ID: id, Forget: true})
			}
		}
		if err := s.Change(p.Class, edits, nil, nil, actor()); err != nil {
			return err
		}
		fmt.Printf("%s: forgot %d items\n", p.Class, len(edits))
		return nil
	})
}

func cmdLearnNote(args []string) error {
	fs := flags("learn note", "CLASS [TEXT...] [--clear]")
	clear := fs.Bool("clear", false, "remove the class's notes first")
	return learnCmd(fs, args, 1, true, func(s *learn.Store, lc learn.Config, pos []string) error {
		p, err := profileOf(s, pos[0], lc)
		if err != nil {
			return err
		}
		text := oneLine(strings.Join(pos[1:], " "))
		if text == "" && !*clear {
			fmt.Println(cmp.Or(p.Notes, "no notes"))
			return nil
		}
		if *clear {
			p.Notes = ""
		}
		return s.SetNotes(p.Class, strings.Trim(p.Notes+"\n"+text, "\n"))
	})
}

func setLearned(name string, learned bool) func([]string) error {
	return func(args []string) error {
		return learnCmd(flags(name, "BOOT..."), args, 1, true, func(s *learn.Store, _ learn.Config, pos []string) error {
			for _, id := range pos {
				b, err := s.SetLearned(id, learned)
				if err != nil {
					return err
				}
				fmt.Printf("%s: the boot of %s at %s is %s the baseline\n", b.Class, b.Node, b.Start.Local().Format("2006-01-02 15:04"), map[bool]string{true: "in", false: "out of"}[learned])
			}
			return nil
		})
	}
}

func setFrozen(name string, frozen bool) func([]string) error {
	return func(args []string) error {
		return learnCmd(flags(name, "CLASS"), args, 1, true, func(s *learn.Store, _ learn.Config, pos []string) error {
			return s.SetFrozen(pos[0], frozen)
		})
	}
}

func cmdLearnExport(args []string) error {
	fs := flags("learn export", "CLASS")
	return learnCmd(fs, args, 1, false, func(s *learn.Store, lc learn.Config, pos []string) error {
		p, err := profileOf(s, pos[0], lc)
		if err != nil {
			return err
		}
		return learn.WriteSheet(os.Stdout, p)
	})
}

func cmdLearnImport(args []string) error {
	fs := flags("learn import", "FILE|-")
	return learnCmd(fs, args, 1, true, func(s *learn.Store, lc learn.Config, pos []string) error {
		in := io.Reader(os.Stdin)
		if pos[0] != "-" {
			f, err := os.Open(pos[0])
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		return importSheet(s, lc, in)
	})
}

func importSheet(s *learn.Store, lc learn.Config, in io.Reader) error {
	sh, err := learn.ReadSheet(in)
	if err != nil {
		return err
	}
	p, err := s.Profile(sh.Class, lc)
	if err != nil {
		return err
	}
	edits := sh.Changes(p)
	if err := s.Change(sh.Class, edits, sh.Notes, sh.Frozen, actor()); err != nil {
		return err
	}
	fmt.Printf("%s: %d items changed\n", sh.Class, len(edits))
	return nil
}

func cmdLearnEdit(args []string) error {
	fs := flags("learn edit", "CLASS   (uses $VISUAL or $EDITOR)")
	return learnCmd(fs, args, 1, true, func(s *learn.Store, lc learn.Config, pos []string) error {
		p, err := profileOf(s, pos[0], lc)
		if err != nil {
			return err
		}
		ed := cmp.Or(os.Getenv("VISUAL"), os.Getenv("EDITOR"), "vi")
		if _, err := exec.LookPath(strings.Fields(ed)[0]); err != nil {
			return fmt.Errorf("no editor here (%s): in a container, edit on the host with\n  flapmon learn export %s > sheet; $EDITOR sheet; flapmon learn import - < sheet", ed, p.Class)
		}
		var before bytes.Buffer
		if err := learn.WriteSheet(&before, p); err != nil {
			return err
		}
		f, err := os.CreateTemp("", "flapmon-learn-*.txt")
		if err != nil {
			return err
		}
		if _, err := f.Write(before.Bytes()); err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		c := exec.Command("sh", "-c", ed+` "$1"`, "sh", f.Name())
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			return fmt.Errorf("editor: %w; nothing changed, your copy is %s", err, f.Name())
		}
		after, err := os.ReadFile(f.Name())
		if err != nil {
			return err
		}
		if bytes.Equal(after, before.Bytes()) {
			os.Remove(f.Name())
			fmt.Println("no changes")
			return nil
		}
		if err := importSheet(s, lc, bytes.NewReader(after)); err != nil {
			return fmt.Errorf("%w; nothing changed, your copy is %s", err, f.Name())
		}
		return os.Remove(f.Name())
	})
}

// learnNames are completion candidates: classes, or a class's items.
func learnNames(cfgPath, class string) []candidate {
	s, lc, err := openLearn(cfgPath, false)
	if err != nil {
		return nil
	}
	defer s.Close()
	var out []candidate
	if class == "" {
		classes, _ := s.Classes()
		for _, c := range classes {
			out = append(out, candidate{c, ""})
		}
		return out
	}
	p, err := s.Profile(class, lc)
	if err != nil {
		return nil
	}
	for _, it := range p.Items {
		out = append(out, candidate{it.ID, clip(it.Text, 70)})
	}
	return out
}

func bootNames(cfgPath string) []candidate {
	s, _, err := openLearn(cfgPath, false)
	if err != nil {
		return nil
	}
	defer s.Close()
	bs, _ := s.Boots("", "", 50)
	var out []candidate
	for _, b := range bs {
		out = append(out, candidate{b.ID, b.Node + " " + clip(verdictOf(b), 60)})
	}
	return out
}
