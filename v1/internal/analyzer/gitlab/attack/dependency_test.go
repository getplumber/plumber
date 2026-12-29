package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestDependency(t *testing.T) {
	t.Parallel()
	ci, err := model.Build(model.Decode(".gitlab-ci.yml", []byte("build:\n  script:\n    - make\n")), nil)
	require.NoError(t, err)
	image := finding.Finding{Control: "ci.image", Check: "forbidden_tags", Job: "build", Refs: []string{"registry.gitlab.com/acme/x:1"}}
	include := finding.Finding{Control: "ci.include", Check: "forbidden_versions", Refs: []string{"gitlab.com/acme/ci"}}
	project := func(path string) *model.Project {
		return &model.Project{Path: path, Host: "gitlab.com", RegistryHost: "registry.gitlab.com"}
	}
	token := []model.SettingsVariable{{Name: "TOKEN", Environment: "*", Protected: true}}
	type want struct {
		paths []string
	}
	tests := []struct {
		name      string
		finding   finding.Finding
		project   *model.Project
		variables []model.SettingsVariable
		want      want
	}{
		{name: "an image", finding: image, project: project("me/app"), variables: token, want: want{[]string{"C If `registry.gitlab.com/acme/x:1` is compromised, it can use TOKEN"}}},
		{name: "an image of the same group", finding: image, project: project("Acme/team/app"), variables: token},
		{name: "an include", finding: include, project: project("me/app"), variables: token, want: want{[]string{"C If `gitlab.com/acme/ci` is compromised, it can use TOKEN"}}},
		{name: "an include that isn't pinned", finding: finding.Finding{Control: "ci.include", Check: "pinned", Refs: []string{"https://ci.example.com/a.yml"}}, project: project("me/app"), variables: token, want: want{[]string{"C If `https://ci.example.com/a.yml` is compromised, it can use TOKEN"}}},
		{name: "an include, without the project", finding: include, variables: token, want: want{[]string{"C If `gitlab.com/acme/ci` is compromised, it can use TOKEN"}}},
		{name: "variables that aren't known", finding: include, project: project("me/app")},
		{name: "a finding of another check", finding: finding.Finding{Control: "ci.image", Check: "authorized_sources", Job: "build", Refs: []string{"x"}}, variables: token},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			paths, err := dependency(t.Context(), &document.Document{CI: ci, Project: tt.project, Variables: tt.variables}, []finding.Finding{tt.finding})
			require.NoError(t, err)
			var got []string
			for _, p := range paths {
				got = append(got, string(p.Grade)+" "+p.Title)
			}
			assert.Equal(t, tt.want, want{paths: got})
		})
	}
}
