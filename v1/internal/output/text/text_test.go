package text

import (
	"errors"
	"strings"
	"testing"

	"github.com/muesli/termenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/report"
)

func newPrinter(r report.Report) *printer {
	return &printer{palette: newPalette(termenv.Ascii), opts: Options{Profile: termenv.Ascii, Target: "o/r", Version: "1.0.0", MinScore: 100}, report: r}
}

func sample() report.Report {
	path := finding.Path{Grade: "E", Title: "Anyone can use `KEY`", Steps: []finding.Step{
		{Kind: "entry", File: "a.yml", Line: 1, Text: "anyone can start this"},
		{Kind: "link", Code: "GH-WORKFLOW-RUN-1", File: "a.yml", Line: 2, Text: "their text runs as code"},
		{Kind: "goal", File: "a.yml", Line: 3, Text: "the job holds `KEY`"},
	}}
	return report.Report{
		Paths: []finding.Path{path},
		Findings: []finding.Finding{
			{Code: "GH-WORKFLOW-RUN-1", Severity: "critical", File: "a.yml", Line: 2, Message: "`${{ x }}` runs as code.", Path: &path},
			{Code: "GH-REPOSITORY-PROTECTION-1", Severity: "low", Message: "`main` isn't protected."},
		},
		Score: &report.Score{Grade: "E", Points: 30},
		Lines: map[finding.Place]string{{File: "a.yml", Line: 1}: "on: issues", {File: "a.yml", Line: 2}: "  - run: echo ${{ x }}", {File: "a.yml", Line: 3}: "KEY: abc"},
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("full") }

func TestWrite(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		options      Options
		want, absent []string
	}{
		{name: "the paths first", options: Options{Profile: termenv.Ascii}, want: []string{"FIX HERE: their text runs as code", "1 other finding", "30 / 100"}, absent: []string{"\x1b", "Path "}},
		{name: "the findings only", options: Options{Profile: termenv.Ascii, Findings: true}, want: []string{"Path     E  Anyone can use KEY", "30 / 100"}, absent: []string{"FIX HERE", "other finding"}},
		{name: "in color", options: Options{Profile: termenv.TrueColor}, want: []string{"\x1b[38;2;9;195;195m╔═\x1b[0m"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			require.NoError(t, Write(&b, sample(), tt.options))
			for _, part := range tt.want {
				assert.Contains(t, b.String(), part)
			}
			for _, part := range tt.absent {
				assert.NotContains(t, b.String(), part)
			}
			for row := range strings.Lines(b.String()) {
				assert.NotRegexp(t, " \n$", row)
			}
		})
	}
	assert.EqualError(t, Write(brokenWriter{}, sample(), Options{}), "write the report: full")
}
