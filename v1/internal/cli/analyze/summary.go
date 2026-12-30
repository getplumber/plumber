package analyze

import (
	"fmt"

	textreport "github.com/getplumber/plumber/v1/internal/output/text"
	"github.com/getplumber/plumber/v1/internal/report"
)

func (c *analyzeCommand) logSummary(r report.Report) {
	if n := len(r.Findings); n > 0 {
		c.log.Warn().Msg("found " + textreport.Plural(n, "finding", "findings"))
	}
	if r.Score != nil {
		c.logScore(*r.Score, len(r.Degraded) > 0)
	}
	if len(r.Degraded) > 0 {
		c.log.Warn().Msg(textreport.Degraded(r.Degraded))
	}
	if len(r.Unchecked) > 0 {
		c.log.Warn().Msg(textreport.Unchecked(r.Unchecked))
	}
}

func (c *analyzeCommand) logScore(s report.Score, degraded bool) {
	text := fmt.Sprintf("Plumber Score %d / 100 (%s)", s.Points, s.Grade)
	if s.Passes(c.minScore) {
		c.log.Info().Msgf("%s: %s", text, s.Grade.Meaning())
		return
	}
	text = fmt.Sprintf("%s, below the minimum of %d: %s", text, c.minScore, s.Grade.Meaning())
	if !degraded {
		text += "\n  " + textreport.AcceptScore(s)
	}
	c.log.Warn().Msg(text)
}
