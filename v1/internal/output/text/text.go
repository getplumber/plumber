// Package text writes the report that people read in a terminal.
package text

import (
	"fmt"
	"io"
	"strings"

	"github.com/muesli/termenv"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

type Options struct {
	Profile  termenv.Profile
	Findings bool
	Target   string
	Version  string
	MinScore int
}

type printer struct {
	palette

	out    strings.Builder
	opts   Options
	report report.Report
}

func Write(w io.Writer, r report.Report, o Options) error {
	p := &printer{palette: newPalette(o.Profile), opts: o, report: r}
	if o.Findings {
		p.findingsByFile()
	} else {
		p.paths()
		p.otherFindings()
	}
	p.score()
	if _, err := io.WriteString(w, p.out.String()); err != nil {
		return fmt.Errorf("write the report: %w", err)
	}
	return nil
}

func (p *printer) line(parts ...string) {
	p.out.WriteString(strings.TrimRight(strings.Join(parts, ""), " ") + "\n")
}

func (p *printer) excerptOf(file string, line int, about ...string) (excerpt, bool) {
	source, ok := p.report.Lines[finding.Place{File: file, Line: line}]
	if !ok {
		return excerpt{}, false
	}
	return newExcerpt(source, about...)
}

func (p *printer) label(name, text string) {
	p.line("    ", p.paint(gray, fmt.Sprintf("%-9s", name)), text)
}
