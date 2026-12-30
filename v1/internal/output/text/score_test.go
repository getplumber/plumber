package text

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestPrinterScore(t *testing.T) {
	t.Parallel()
	degraded := []report.Degradation{{Subject: "github.repository.protection.tags", Reason: "missing right", NotRun: true}}
	const rule = " ────────────────────────────────────────────────────────────────\n"
	const heading = rule + " Plumber Score · o/r · plumber v1.0.0\n\n"
	const letterB = ` ██████╗
 ██╔══██╗  80 / 100
 ██████╔╝  ██████████████████████░░░░░░
 ██╔══██╗  No way in from outside, but protections are missing
 ██████╔╝
 ╚═════╝   0 critical   0 high   0 medium   2 low   1 info

`
	tests := []struct {
		name      string
		score     *report.Score
		degraded  []report.Degradation
		minScore  int
		unchecked []string
		want      string
	}{
		{name: "high enough", score: &report.Score{Grade: "B", Points: 80}, minScore: 71, want: heading + letterB + " Passed: the minimum is 71\n" + rule},
		{
			name: "too low", score: &report.Score{Grade: "B", Points: 80}, minScore: 100,
			want: heading + letterB + ` Failed: the minimum is 100
 To accept this score, run with --min-score B (or --min-score 80), or set it in .plumber.yaml:
     analyze:
       min_score: B
` + rule,
		},
		{
			name: "too low, but no score would pass", score: &report.Score{Grade: "B", Points: 80}, minScore: 100, degraded: degraded,
			want: heading + letterB + ` Failed: the minimum is 100

 ⚠ degraded: 1 check not run
   github.repository.protection.tags  missing right
   what wasn't checked doesn't change the score, but the run exits 3
` + rule,
		},
		{
			name: "checks that are off", score: &report.Score{Grade: "B", Points: 80}, minScore: 71, unchecked: []string{"github.workflow.run.script_injection", "mise"},
			want: heading + letterB + ` Passed: the minimum is 71

 ⚠ an attack path may be missing, because these checks are off in .plumber.yaml:
   github.workflow.run.script_injection
   mise
   set ` + "`enabled: true`" + ` under each name to turn it on
` + rule,
		},
		{name: "no score", want: heading + " No score: no check ran\n" + rule},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPrinter(report.Report{Score: tt.score, Degraded: tt.degraded, Unchecked: tt.unchecked, Findings: []finding.Finding{{Severity: "low"}, {Severity: "info"}, {Severity: "low"}}})
			p.opts.MinScore = tt.minScore
			p.score()
			assert.Equal(t, tt.want, p.out.String())
		})
	}
}
