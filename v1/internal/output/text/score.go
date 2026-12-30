package text

import (
	"fmt"
	"strings"

	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/score"
)

const (
	barWidth  = 28
	ruleWidth = 64
)

func (p *printer) score() {
	rule := " " + p.paint(gray, strings.Repeat("─", ruleWidth))
	p.line(rule)
	p.line(" ", p.paint(gray, p.heading()))
	p.line()
	if s := p.report.Score; s != nil {
		p.letter(*s)
		p.line()
		p.verdict(*s)
	} else {
		p.line(" No score: no check ran")
	}
	if len(p.report.Degraded) > 0 {
		p.line()
		p.line(" ", p.strong(yellow, "⚠ "), indented(Degraded(p.report.Degraded)))
		p.line("   what wasn't checked doesn't change the score, but the run exits 3")
	}
	if len(p.report.Unchecked) > 0 {
		p.line()
		p.line(" ", p.strong(yellow, "⚠ "), indented(Unchecked(p.report.Unchecked)))
	}
	p.line(rule)
}

func (p *printer) heading() string {
	version := p.opts.Version
	if version != "" && version[0] >= '0' && version[0] <= '9' {
		version = "v" + version
	}
	return strings.Join([]string{"Plumber Score", printable(p.opts.Target), "plumber " + version}, " · ")
}

func (p *printer) letter(s report.Score) {
	color := gradeColor(s.Grade)
	full := s.Points * barWidth / 100
	beside := []string{
		"",
		p.strong(color, fmt.Sprintf("%d / 100", s.Points)),
		p.paint(color, strings.Repeat("█", full)) + p.paint(gray, strings.Repeat("░", barWidth-full)),
		capitalized(score.Meaning(s.Grade)),
		"",
		p.counts(),
	}
	for i, row := range letterOf(s.Grade) {
		p.line(" ", p.strong(color, row), "  ", beside[i])
	}
}

func (p *printer) counts() string {
	count := map[string]int{}
	for _, f := range p.report.Findings {
		count[f.Severity]++
	}
	var parts []string
	for _, severity := range severities() {
		text := fmt.Sprintf("%d %s", count[severity], severity)
		if count[severity] > 0 {
			text = p.strong(severityColor(severity), text)
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, "   ")
}

func (p *printer) verdict(s report.Score) {
	if s.Points >= p.opts.MinScore {
		p.line(" ", p.strong(green, "Passed"), fmt.Sprintf(": the minimum is %d", p.opts.MinScore))
		return
	}
	p.line(" ", p.strong(red, "Failed"), fmt.Sprintf(": the minimum is %d", p.opts.MinScore))
	if len(p.report.Degraded) == 0 {
		p.line(" ", indented(capitalized(AcceptScore(s))))
	}
}

func capitalized(text string) string {
	return strings.ToUpper(text[:1]) + text[1:]
}

func indented(text string) string {
	return strings.ReplaceAll(text, "\n", "\n ")
}
