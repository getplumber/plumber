package text

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/getplumber/plumber/v1/internal/catalog/builtin"
	"github.com/getplumber/plumber/v1/internal/finding"
)

const fullPaths = 5

type stop struct {
	file     string
	line     int
	texts    []string
	fix      string
	messages []string
	goal     bool
}

func (p *printer) drawn() []finding.Path {
	return p.report.Paths[:min(len(p.report.Paths), fullPaths)]
}

func (p *printer) paths() {
	for _, path := range p.drawn() {
		p.path(path)
	}
	p.morePaths(p.report.Paths[len(p.drawn()):])
}

func (p *printer) morePaths(paths []finding.Path) {
	if len(paths) == 0 {
		return
	}
	p.line(" ", p.bold(Plural(len(paths), "more path", "more paths")))
	p.line()
	places := map[string]int{}
	var titles []string
	for _, path := range paths {
		title := p.title(path)
		if places[title] == 0 {
			titles = append(titles, title)
		}
		places[title]++
	}
	for _, title := range titles {
		note := ""
		if n := places[title]; n > 1 {
			note = p.paint(gray, fmt.Sprintf(" (%d times)", n))
		}
		p.line("   ", title, note)
	}
	p.line()
}

func (p *printer) title(path finding.Path) string {
	return p.strong(gradeColor(path.Grade), string(path.Grade)) + "  " + plain(path.Title)
}

func (p *printer) path(path finding.Path) {
	stops, barriers := stopsOf(path)
	toFix, hasFix := stepToFix(path)
	p.line(" ", p.strong(gradeColor(path.Grade), string(path.Grade)), "  ", p.bold(plain(path.Title)))
	p.line()
	width := 3
	for _, s := range stops {
		width = max(width, len(strconv.Itoa(s.line)))
	}
	for i, s := range stops {
		if i == 0 || s.file != stops[i-1].file {
			p.place(s.file, i == 0)
		}
		if s.fix != "" {
			s.messages = p.messagesOf(toFix)
		}
		p.stop(s, i, len(stops), width)
	}
	p.line()
	for _, b := range barriers {
		p.label("Barrier", plain(b))
	}
	if hasFix {
		p.fix(toFix.Code, toFix.File)
		p.labels(toFix.Code, techniquesOf(path)...)
		p.sameResult(path, toFix)
	}
	p.line()
}

func techniquesOf(path finding.Path) []string {
	var out []string
	for _, s := range path.Steps {
		if s.Technique != "" && !slices.Contains(out, s.Technique) {
			out = append(out, s.Technique)
		}
	}
	return out
}

func (p *printer) labels(code string, techniques ...string) {
	issue, _ := builtin.LookupIssue(code)
	if all := slices.Concat(issue.Labels(), techniques); len(all) > 0 {
		p.label("Labels", p.paint(gray, strings.Join(all, " · ")))
	}
}

func (p *printer) sameResult(path finding.Path, toFix finding.Step) {
	others := map[fixPlace]bool{}
	for _, other := range p.report.Paths {
		if other.Grade != path.Grade || other.Title != path.Title {
			continue
		}
		if s, ok := stepToFix(other); ok && fixOf(s) != fixOf(toFix) {
			others[fixOf(s)] = true
		}
	}
	switch len(others) {
	case 0:
	case 1:
		p.label("Note", "1 other path has the same result: fix both to close it")
	default:
		p.label("Note", fmt.Sprintf("%d other paths have the same result: fix them all to close it", len(others)))
	}
}

func stepToFix(path finding.Path) (finding.Step, bool) {
	steps := inOrder(path.Steps)
	i := slices.IndexFunc(steps, func(s finding.Step) bool { return s.Code != "" && s.Kind != finding.KindBarrier })
	if i < 0 {
		return finding.Step{}, false
	}
	return steps[i], true
}

func (p *printer) fixHere(file string) string {
	if isElsewhere(file) {
		return ""
	}
	return p.strong(red, "FIX HERE: ")
}

func (p *printer) fix(code, file string) {
	if isElsewhere(file) {
		p.label("Fix", p.paint(green, elsewhere))
		return
	}
	if issue, ok := builtin.LookupIssue(code); ok {
		p.label("Fix", p.paint(green, issue.Fix))
	}
}

func (p *printer) messagesOf(s finding.Step) []string {
	var out []string
	for _, f := range p.report.Findings {
		if f.Code == s.Code && f.File == s.File && f.Line == s.Line {
			out = append(out, f.Message)
		}
	}
	return out
}

func (p *printer) place(file string, first bool) {
	pipe := p.paint(teal, "║") + "  "
	if first {
		pipe = ""
	}
	p.line("    ", pipe, p.bold(fileName(file)))
}

func stopsOf(path finding.Path) (stops []stop, barriers []string) {
	fixed := false
	for _, s := range inOrder(path.Steps) {
		if s.Kind == finding.KindBarrier {
			barriers = append(barriers, s.Text)
			continue
		}
		last := len(stops) - 1
		if last < 0 || s.File == "" || stops[last].file != s.File || stops[last].line != s.Line {
			stops = append(stops, stop{file: s.File, line: s.Line})
			last++
		}
		at := &stops[last]
		at.goal = at.goal || s.Kind == finding.KindGoal
		if !fixed && s.Code != "" {
			fixed, at.fix, at.texts = true, s.Text, nil
			continue
		}
		at.texts = append(at.texts, s.Text)
	}
	return stops, barriers
}

func inOrder(steps []finding.Step) []finding.Step {
	out := slices.Clone(steps)
	slices.SortStableFunc(out, func(a, b finding.Step) int {
		if a.Kind != finding.KindGoal || b.Kind != finding.KindGoal || a.File != b.File {
			return 0
		}
		return cmp.Compare(a.Line, b.Line)
	})
	return out
}

func (p *printer) stop(s stop, i, count, width int) {
	turn := "╠"
	if i == 0 {
		turn = "╔"
	}
	if i == count-1 {
		turn = "╚"
	}
	arrow := "═"
	if s.goal {
		arrow = "▶"
	}
	below := p.paint(teal, "║")
	if i == count-1 {
		below = " "
	}
	number := strings.Repeat(" ", width)
	if s.line > 0 {
		number = fmt.Sprintf("%*d", width, s.line)
	}
	bar := p.paint(gray, " │   ")
	head := "    " + p.paint(teal, turn+arrow) + " " + p.paint(gray, number) + bar
	next := "    " + below + strings.Repeat(" ", width+2) + bar
	source, ok := p.excerptOf(s.file, s.line, slices.Concat([]string{s.fix}, s.messages, s.texts)...)
	if ok {
		p.source(head, next, source, s.file, s.fix)
		head = next
	} else if s.fix != "" {
		p.line(head, p.fixHere(s.file), plain(s.fix))
		head = next
	}
	for _, text := range s.texts {
		p.line(head, p.paint(gray, plain(text)))
		head = next
	}
}

func (p *printer) source(head, next string, e excerpt, file, fix string) {
	if fix == "" {
		p.line(head, e.text())
		return
	}
	p.marked(head, next, e, red, p.fixHere(file)+plain(fix))
}

func (p *printer) marked(head, next string, e excerpt, color lipgloss.Color, text string) {
	bracket, tail := e.underline()
	p.line(head, e.before, p.strong(color, e.marked), e.after)
	p.line(next, p.paint(color, bracket))
	p.line(next, p.paint(color, tail), text)
}
