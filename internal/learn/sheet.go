package learn

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
)

// The sheet is a baseline as text to edit: one line per item, the mark
// first, like git rebase's list. Reading it back changes marks and notes
// only. Lines left out change nothing, so boots learned while it was open
// aren't lost.

const sheetHelp = `# The %s baseline: %d boots of %s, %s.
#
# Change the first word of a line:
#   auto      decide from the boots (the status column says what they show)
#   expected  normal, whether a boot has it or not
#   required  report a boot without it
#   watch     report every boot that has it
#   forget    drop what was learned about it
# A line "note: ..." under an item is given to the model with its alerts, as
# are the notes of the class. Deleting a line changes nothing.
# Rules (rule:NAME) keep alerting during boots until marked expected.

`

// WriteSheet writes a profile for editing.
func WriteSheet(w io.Writer, p *Profile) error {
	b := bufio.NewWriter(w)
	fmt.Fprintf(b, sheetHelp, p.Class, p.Boots, plural(len(p.Nodes), "node"), p.State())
	fmt.Fprintf(b, "class: %s\n", p.Class)
	fmt.Fprintf(b, "learning: %s\n\n", map[bool]string{false: "on", true: "frozen"}[p.Frozen])
	fmt.Fprintf(b, "notes:\n")
	for _, l := range strings.Split(p.Notes, "\n") {
		if l != "" {
			fmt.Fprintf(b, "  %s\n", l)
		}
	}
	fmt.Fprintf(b, "\nitems:\n")
	width := 12
	for _, it := range p.Items {
		width = max(width, len(it.ID))
	}
	for _, it := range p.Items {
		text := it.Text
		if it.App != "" && !strings.HasPrefix(it.ID, "unit:") {
			text = it.App + ": " + text
		}
		if it.IsError() {
			text = "[" + it.Severity + "] " + text
		}
		fmt.Fprintf(b, "%-8s  %-6s  %5s  %-*s  %s\n", cmp.Or(it.Mark, "auto"), it.Status, fmt.Sprintf("%d/%d", it.Boots, p.Boots), min(width, 60), it.ID, strings.Join(strings.Fields(clip(text, 200)), " "))
		if it.Note != "" {
			fmt.Fprintf(b, "    note: %s\n", it.Note)
		}
	}
	return b.Flush()
}

// Sheet is what an edited sheet says.
type Sheet struct {
	Class  string
	Frozen *bool
	Notes  *string
	Edits  []Edit
}

// ReadSheet parses a sheet. Every mistake is reported with its line, and
// nothing is applied unless all of it parses.
func ReadSheet(r io.Reader) (*Sheet, error) {
	s := &Sheet{}
	section := ""
	var notes []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimRight(sc.Text(), " \t\r")
		body := strings.TrimSpace(line)
		indented := body != "" && line != body
		bad := func(format string, a ...any) error { return fmt.Errorf("line %d: %s", n, fmt.Sprintf(format, a...)) }
		if body == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !indented {
			k, v, ok := strings.Cut(body, ":")
			v = strings.TrimSpace(v)
			switch {
			case section == "" && ok && k == "class":
				s.Class = v
				continue
			case section == "" && ok && k == "learning":
				if v != "on" && v != "frozen" {
					return nil, bad("learning is on or frozen, not %q", v)
				}
				f := v == "frozen"
				s.Frozen = &f
				continue
			case body == "notes:" || body == "items:":
				section = k
				if k == "notes" {
					s.Notes = new(string)
				}
				continue
			}
		}
		switch section {
		case "notes":
			notes = append(notes, body)
		case "items":
			if indented {
				note, ok := strings.CutPrefix(body, "note:")
				if !ok || len(s.Edits) == 0 {
					return nil, bad("expected \"note: …\" under an item, got %q", clip(body, 60))
				}
				s.Edits[len(s.Edits)-1].Note = strings.TrimSpace(note)
				continue
			}
			f := strings.Fields(body)
			e := Edit{Forget: f[0] == "forget"}
			if !e.Forget {
				var err error
				if e.Mark, err = ParseMark(f[0]); err != nil {
					return nil, bad("%v", err)
				}
			}
			// mark, status, boots, id; or just mark and id for an item
			// added by hand.
			switch {
			case len(f) >= 4 && strings.Contains(f[2], "/"):
				e.ID = f[3]
			case len(f) == 2:
				e.ID = f[1]
			default:
				return nil, bad("expected \"MARK STATUS BOOTS ID text\" or \"MARK ID\", got %q", clip(body, 60))
			}
			if seen[e.ID] {
				return nil, bad("%s is listed twice", e.ID)
			}
			seen[e.ID] = true
			s.Edits = append(s.Edits, e)
		default:
			return nil, bad("unexpected %q", clip(body, 60))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if s.Class == "" {
		return nil, fmt.Errorf("no \"class: NAME\" line")
	}
	if s.Notes != nil {
		*s.Notes = strings.Join(notes, "\n")
	}
	return s, nil
}

// Changes drops the edits that change nothing, so an item keeps the name
// of whoever last marked it.
func (s *Sheet) Changes(p *Profile) []Edit {
	return slices.DeleteFunc(slices.Clone(s.Edits), func(e Edit) bool {
		it := p.item(e.ID)
		if it == nil {
			return e.Forget || e.Mark == Auto && e.Note == ""
		}
		return !e.Forget && it.Mark == e.Mark && it.Note == e.Note
	})
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
