package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestUntrustedCode(t *testing.T) {
	t.Parallel()
	const yaml = "test:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script:\n    - ./test.sh\n"
	ci, err := model.Build(model.Decode(".gitlab-ci.yml", []byte(yaml)), nil)
	require.NoError(t, err)
	found := []finding.Finding{{Code: "GL-PROJECT-VARIABLES-1", Control: "project.variables", Check: "protected", Refs: []string{"TOKEN"}}}
	type want struct {
		grades []string
	}
	tests := []struct {
		name     string
		ci       *model.Config
		findings []finding.Finding
		want     want
	}{
		{name: "an unprotected token", ci: ci, findings: found, want: want{grades: []string{"D"}}},
		{name: "no job", ci: &model.Config{}, findings: found},
		{name: "a finding of another check of the control", ci: ci, findings: []finding.Finding{{Control: "project.variables", Check: "masked", Refs: []string{"TOKEN"}}}},
		{name: "a finding of another control", ci: ci, findings: []finding.Finding{{Control: "ci.script", Check: "unsafe_variable_expansion", Refs: []string{"TOKEN"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{CI: tt.ci, Variables: []model.SettingsVariable{{Name: "TOKEN", Environment: "*"}}}
			paths, err := untrustedCode(t.Context(), doc, tt.findings)
			require.NoError(t, err)
			var grades []string
			for _, p := range paths {
				grades = append(grades, string(p.Grade))
			}
			assert.Equal(t, tt.want.grades, grades)
		})
	}
}
