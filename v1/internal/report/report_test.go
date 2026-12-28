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
