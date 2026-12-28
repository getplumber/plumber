package document

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestDocumentProblems(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []string
	}
	tests := []struct {
		name string
		ci   *model.Config
		want want
	}{
		{name: "no problem", ci: &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}}},
		{
			name: "each problem with the path of its file",
			ci: &model.Config{
				Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml", Problems: []model.Problem{{File: ".gitlab-ci.yml", Line: 3, Message: "x"}, {File: "ci/a.yml", Line: 1, Message: "y"}}},
			},
			want: want{problems: []string{".gitlab-ci.yml: line 3: x", "ci/a.yml: line 1: y"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &Document{CI: tt.ci}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}

func TestOfflineProject(t *testing.T) {
	t.Parallel()
	type want struct {
		project *model.Project
	}
	tests := []struct {
		name string
		env  map[string]string
		want want
	}{
		{
			name: "the CI variables",
			env:  map[string]string{"CI_SERVER_FQDN": "Git.Acme.io", "CI_PROJECT_PATH": "acme/app", "CI_DEFAULT_BRANCH": "main"},
			want: want{project: &model.Project{Path: "acme/app", Host: "git.acme.io", RegistryHost: "registry.git.acme.io", DefaultBranch: "main"}},
		},
		{
			name: "the registry GitLab names",
			env:  map[string]string{"CI_SERVER_FQDN": "git.acme.io", "CI_REGISTRY": "Images.Acme.io:5050"},
			want: want{project: &model.Project{Host: "git.acme.io", RegistryHost: "images.acme.io:5050"}},
		},
		{name: "the default branch alone", env: map[string]string{"CI_DEFAULT_BRANCH": "trunk"}, want: want{project: &model.Project{DefaultBranch: "trunk"}}},
		{name: "no CI variable", env: map[string]string{"HOME": "/root"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{project: OfflineProject(tt.env)})
		})
	}
}
