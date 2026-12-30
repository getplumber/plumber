package report

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestReport(t *testing.T) {
	t.Parallel()
	r := Report{Findings: []finding.Finding{{Code: "GL-CI-IMAGE-2"}}, Degraded: []Degradation{{Subject: "gitlab.project.variables.masked", Reason: "missing right", NotRun: true}}}
	assert.Len(t, r.Findings, 1)
	assert.Len(t, r.Degraded, 1)
}

func TestScorePasses(t *testing.T) {
	t.Parallel()
	type want struct {
		passes bool
	}
	tests := []struct {
		name    string
		points  int
		minimum int
		want    want
	}{
		{name: "above", points: 72, minimum: 71, want: want{passes: true}},
		{name: "at the minimum", points: 71, minimum: 71, want: want{passes: true}},
		{name: "below", points: 70, minimum: 71},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{passes: Score{Points: tt.points}.Passes(tt.minimum)})
		})
	}
}
