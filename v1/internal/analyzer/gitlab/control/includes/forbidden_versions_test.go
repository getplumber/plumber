package includes

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestForbiddenVersions(t *testing.T) {
	t.Parallel()
	type want struct {
		needs  []check.Need
		notice string
		unless string
	}
	needs := []check.Need{need.Pipeline, check.Optional(need.Project)}
	tests := []struct {
		name string
		cfg  configgitlab.ForbiddenVersions
		want want
	}{
		{
			name: "the default branch forbidden warns offline unless CI_DEFAULT_BRANCH is set",
			cfg:  configgitlab.ForbiddenVersions{DefaultBranchIsForbiddenVersion: true},
			want: want{
				needs:  needs,
				notice: "the default branch isn't known without CI_DEFAULT_BRANCH, so default_branch_is_forbidden_version adds no version",
				unless: "CI_DEFAULT_BRANCH",
			},
		},
		{name: "the default branch allowed never warns", want: want{needs: needs}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := ForbiddenVersions(tt.cfg)
			assert.Equal(t, "forbidden_versions", ck.Name)
			assert.Equal(t, "gitlab.includes.forbidden_versions", ck.Policy)
			assert.Equal(t, tt.want, want{needs: ck.Needs, notice: ck.OfflineNotice, unless: ck.OfflineUnless})
			_, err := ck.Input(&document.Document{CI: &model.Config{}})
			require.NoError(t, err)
		})
	}
}

func TestForbiddenVersionsOf(t *testing.T) {
	t.Parallel()
	type want struct {
		input forbiddenVersionsInput
	}
	cfg := configgitlab.ForbiddenVersions{ForbiddenVersions: []string{"main"}, DefaultBranchIsForbiddenVersion: true}
	settings := forbiddenVersionsSettings{ForbiddenVersions: []string{"main"}, DefaultBranchIsForbiddenVersion: true}
	ci := &model.Config{Path: ".gitlab-ci.yml", Includes: []model.Included{{Kind: "project", Location: "/t.yml", Ref: "develop", Line: 2}}}
	includes := []versionedInclude{{Source: "/t.yml", Version: "develop", File: ".gitlab-ci.yml", Line: 2}}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the project's default branch",
			doc:  &document.Document{CI: ci, Project: &model.Project{DefaultBranch: "develop"}, Environment: map[string]string{"CI_DEFAULT_BRANCH": "trunk"}},
			want: want{input: forbiddenVersionsInput{Includes: includes, DefaultBranch: "develop", Config: settings}},
		},
		{
			name: "offline, CI_DEFAULT_BRANCH",
			doc:  &document.Document{CI: ci, Environment: map[string]string{"CI_DEFAULT_BRANCH": "trunk"}},
			want: want{input: forbiddenVersionsInput{Includes: includes, DefaultBranch: "trunk", Config: settings}},
		},
		{
			name: "offline, no default branch",
			doc:  &document.Document{CI: ci},
			want: want{input: forbiddenVersionsInput{Includes: includes, Config: settings}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{input: forbiddenVersionsOf(tt.doc, cfg)})
		})
	}
}
