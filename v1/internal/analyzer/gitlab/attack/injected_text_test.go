package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestInjectedText(t *testing.T) {
	t.Parallel()
	const file = ".gitlab-ci.yml"
	const yaml = "test:\n  rules:\n    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"\n  script:\n    - eval \"$CI_COMMIT_MESSAGE\"\n"
	token := []model.SettingsVariable{{Name: "TOKEN", Environment: "*"}}
	found := []finding.Finding{{Code: "GL-CI-SCRIPT-1", Control: "ci.script", Check: "unsafe_variable_expansion", File: file, Line: 5, Job: "test", Refs: []string{"CI_COMMIT_MESSAGE"}}}
	type want struct {
		grades []string
	}
	tests := []struct {
		name      string
		findings  []finding.Finding
		variables []model.SettingsVariable
		want      want
	}{
		{name: "a merge request next to a token", findings: found, variables: token, want: want{grades: []string{"D"}}},
		{name: "the variables aren't known", findings: found},
		{name: "a finding about something else", findings: []finding.Finding{{Control: "ci.script", Check: "unsafe_variable_expansion", Job: "test"}}, variables: token},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ci, err := model.Build(model.Decode(file, []byte(yaml)), nil)
			require.NoError(t, err)
			paths, err := injectedText(t.Context(), &document.Document{CI: ci, Variables: tt.variables}, tt.findings)
			require.NoError(t, err)
			var grades []string
			for _, p := range paths {
				grades = append(grades, string(p.Grade))
			}
			assert.Equal(t, tt.want.grades, grades)
		})
	}
}
