package analyze

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestAnalyzeCommandLogSummary(t *testing.T) {
	t.Parallel()
	degraded := []report.Degradation{{Subject: "gitlab.project.variables.masked", Reason: "missing right", NotRun: true}}
	type want struct {
		logs string
	}
	tests := []struct {
		name   string
		report report.Report
		want   want
	}{
		{name: "nothing to say, no log"},
		{name: "one finding", report: report.Report{Findings: []finding.Finding{{Code: "X-1"}}}, want: want{logs: `{"level":"warn","message":"found 1 finding"}` + "\n"}},
		{name: "findings", report: report.Report{Findings: twoFindings}, want: want{logs: `{"level":"warn","message":"found 2 findings"}` + "\n"}},
		{
			name:   "a degraded run, with no advice to accept its score",
			report: report.Report{Score: &report.Score{Grade: "B", Points: 70}, Degraded: degraded},
			want: want{logs: `{"level":"warn","message":"Plumber Score 70 / 100 (B), below the minimum of 71: no way in from outside, but protections are missing"}` + "\n" +
				`{"level":"warn","message":"degraded: 1 check not run\n  gitlab.project.variables.masked  missing right"}` + "\n"},
		},
		{
			name:   "a check of the attack paths is off",
			report: report.Report{Unchecked: []string{"mise"}},
			want:   want{logs: "{\"level\":\"warn\",\"message\":\"an attack path may be missing, because these checks are off in .plumber.yaml:\\n  mise\\n  set `enabled: true` under each name to turn it on\"}\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, _, _, logs := newTestCommand(t, nil, "")
			c.minScore = 71
			c.logSummary(tt.report)
			assert.Equal(t, tt.want, want{logs: logs.String()})
		})
	}
}

func TestAnalyzeCommandLogScore(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		score    report.Score
		degraded bool
		want     string
	}{
		{name: "high enough", score: report.Score{Grade: "B", Points: 80}, want: `{"level":"info","message":"Plumber Score 80 / 100 (B): no way in from outside, but protections are missing"}` + "\n"},
		{
			name: "too low, in a run that can't pass", score: report.Score{Grade: "B", Points: 70}, degraded: true,
			want: `{"level":"warn","message":"Plumber Score 70 / 100 (B), below the minimum of 71: no way in from outside, but protections are missing"}` + "\n",
		},
		{
			name: "an E", score: report.Score{Grade: "E", Points: 12},
			want: `{"level":"warn","message":"Plumber Score 12 / 100 (E), below the minimum of 71: anyone can reach your secrets or releases today\n  to accept this score, run with --min-score E (which accepts any score), or set it in .plumber.yaml:\n    analyze:\n      min_score: E"}` + "\n",
		},
		{
			name: "too low", score: report.Score{Grade: "C", Points: 62},
			want: `{"level":"warn","message":"Plumber Score 62 / 100 (C), below the minimum of 71: one compromised third party is enough to reach your secrets or releases\n  to accept this score, run with --min-score C (or --min-score 62), or set it in .plumber.yaml:\n    analyze:\n      min_score: C"}` + "\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, _, _, logs := newTestCommand(t, nil, "")
			c.minScore = 71
			c.logScore(tt.score, tt.degraded)
			assert.Equal(t, tt.want, logs.String())
		})
	}
}
