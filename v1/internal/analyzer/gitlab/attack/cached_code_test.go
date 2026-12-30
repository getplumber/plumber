package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestCachedCode(t *testing.T) {
	t.Parallel()
	const file = ".gitlab-ci.yml"
	const yaml = `default:
  cache:
    paths: [node_modules]
    unprotect: true
test:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script: npm ci
publish:
  rules:
    - if: $CI_COMMIT_TAG
  script: npm publish
`
	token := []model.SettingsVariable{{Name: "TOKEN", Environment: "*", Protected: true}}
	job := finding.Finding{Code: "GL-CI-CACHE-1", Control: "ci.cache", Check: "unprotected_caches", Job: "publish", File: file, Line: 4, Refs: []string{"default"}}
	other := job
	other.Job = "test"
	project := finding.Finding{Code: "GL-PROJECT-CACHE-1", Control: "project.cache", Check: "separate_caches", Refs: []string{"ci_separated_caches"}}
	type want struct {
		grades []string
		also   []string
	}
	tests := []struct {
		name      string
		findings  []finding.Finding
		variables []model.SettingsVariable
		want      want
	}{
		{name: "the job shares its cache", findings: []finding.Finding{job}, variables: token, want: want{grades: []string{"D"}, also: []string{"GL-CI-CACHE-1"}}},
		{
			name:      "the project shares its caches",
			findings:  []finding.Finding{project},
			variables: token, want: want{grades: []string{"D"}, also: []string{"GL-PROJECT-CACHE-1"}},
		},
		{
			name:      "both share it",
			findings:  []finding.Finding{job, project},
			variables: token, want: want{grades: []string{"D"}, also: []string{"GL-CI-CACHE-1", "GL-PROJECT-CACHE-1"}},
		},
		{name: "only the job of the merge request shares it", findings: []finding.Finding{other}, variables: token},
		{name: "no finding about a cache", findings: []finding.Finding{{Control: "ci.script", Check: "unverified_scripts", Refs: []string{"x"}}}, variables: token},
		{name: "the variables aren't known", findings: []finding.Finding{job}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ci, err := model.Build(model.Decode(file, []byte(yaml)), nil)
			require.NoError(t, err)
			paths, err := cachedCode(t.Context(), &document.Document{CI: ci, Variables: tt.variables}, tt.findings)
			require.NoError(t, err)
			var grades, also []string
			for _, p := range paths {
				grades = append(grades, string(p.Grade))
				for _, link := range p.Also {
					also = append(also, link.Code)
				}
			}
			assert.Equal(t, tt.want.grades, grades)
			assert.ElementsMatch(t, tt.want.also, also)
		})
	}
}
