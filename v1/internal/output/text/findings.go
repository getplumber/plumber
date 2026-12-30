package text

import (
	"cmp"
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/getplumber/plumber/v1/internal/catalog"
	"github.com/getplumber/plumber/v1/internal/catalog/builtin"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func severities() []string {
	return []string{catalog.SeverityCritical, catalog.SeverityHigh, catalog.SeverityMedium, catalog.SeverityLow, catalog.SeverityInfo}
}

func (p *printer) otherFindings() {
	fixes := p.drawnFixes()
	others := slices.DeleteFunc(slices.Clone(p.report.Findings), func(f finding.Finding) bool {
		unusedSetting := f.File == "" && f.Path == nil
		return !unusedSetting && fixes[fixPlace{code: f.Code, at: finding.Place{File: f.File, Line: f.Line}}]
	})
	if len(others) == 0 {
		return
	}
	order := severities()
	slices.SortStableFunc(others, func(a, b finding.Finding) int {
		return cmp.Compare(slices.Index(order, a.Severity), slices.Index(order, b.Severity))
	})
	name, hint := Plural(len(others), "finding", "findings"), "(--findings shows how to fix them)"
	if len(p.report.Paths) > 0 {
		name = Plural(len(others), "other finding", "other findings")
	}
	if len(others) == 1 {
		hint = "(--findings shows how to fix it)"
	}
	p.line(" ", p.bold(name), " ", p.paint(gray, hint))
	p.line()
	codeWidth, titleWidth := 0, 0
	for _, f := range others {
		codeWidth = max(codeWidth, len(f.Code))
		titleWidth = max(titleWidth, lipgloss.Width(titleOf(f)))
	}
	for same := range runsOf(others) {
		f, note := same[0], ""
		if len(same) > 1 {
			note = fmt.Sprintf(" (%d times)", len(same))
		}
		p.line("    ", p.severity(f), "  ", fmt.Sprintf("%-*s  %-*s", codeWidth, f.Code, titleWidth, titleOf(f)), "  ", p.paint(gray, placeOf(f)+note))
	}
	p.line()
}

func runsOf(findings []finding.Finding) iter.Seq[[]finding.Finding] {
	return func(yield func([]finding.Finding) bool) {
		for len(findings) > 0 {
			f := findings[0]
			end := slices.IndexFunc(findings, func(o finding.Finding) bool {
				return o.Code != f.Code || o.File != f.File || o.Line != f.Line || o.Severity != f.Severity
			})
			if end < 0 {
				end = len(findings)
			}
			if !yield(findings[:end]) {
				return
			}
			findings = findings[end:]
		}
	}
}

type fixPlace struct {
	code string
	at   finding.Place
}

func fixOf(s finding.Step) fixPlace {
	return fixPlace{code: s.Code, at: finding.Place{File: s.File, Line: s.Line}}
}

func (p *printer) drawnFixes() map[fixPlace]bool {
	out := map[fixPlace]bool{}
	for _, path := range p.drawn() {
		if s, ok := stepToFix(path); ok {
			out[fixOf(s)] = true
		}
	}
	return out
}

func (p *printer) severity(f finding.Finding) string {
	return p.strong(severityColor(f.Severity), fmt.Sprintf("%-8s", f.Severity))
}

func titleOf(f finding.Finding) string {
	issue, ok := builtin.LookupIssue(f.Code)
	if !ok {
		return plain(f.Message)
	}
	return plain(strings.TrimPrefix(issue.Title, "mise: "))
}

func placeOf(f finding.Finding) string {
	if f.Line == 0 {
		return fileName(f.File)
	}
	return fmt.Sprintf("%s:%d", fileName(f.File), f.Line)
}

func (p *printer) findingsByFile() {
	file, started := "", false
	for _, f := range p.report.Findings {
		if !started || f.File != file {
			file, started = f.File, true
			p.line(" ", p.bold(fileName(file)))
			p.line()
		}
		p.finding(f)
	}
}

func (p *printer) finding(f finding.Finding) {
	p.line("  ", p.severity(f), "  ", f.Code, "  ", p.bold(titleOf(f)))
	number := "   "
	if f.Line > 0 {
		number = fmt.Sprintf("%3d", f.Line)
	}
	bar := p.paint(gray, " │   ")
	head := "    " + p.paint(gray, number) + bar
	next := "    " + strings.Repeat(" ", len(number)) + bar
	if e, ok := p.excerptOf(f.File, f.Line, f.Message); ok {
		p.marked(head, next, e, severityColor(f.Severity), plain(f.Message))
	} else {
		p.line(head, plain(f.Message))
	}
	p.fix(f.Code, f.File)
	p.labels(f.Code)
	if f.Path != nil {
		p.label("Path", p.title(*f.Path))
	}
	p.line()
}
