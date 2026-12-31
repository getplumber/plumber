package include

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func TestForbiddenVersions(t *testing.T) {
	t.Parallel()
	type want struct {
		needs   []check.Need
		notices []check.OfflineNotice
	}
	needs := []check.Need{need.Pipeline, check.Optional(need.Project), check.Optional(need.Registry), check.Optional(need.VariableSettings)}
	tests := []struct {
		name string
		cfg  configci.ForbiddenVersions
		want want
	}{
		{
			name: "the default branch forbidden warns offline unless CI_DEFAULT_BRANCH is set",
			cfg:  configci.ForbiddenVersions{DefaultBranchIsForbiddenVersion: true},
			want: want{
				needs:   needs,
				notices: []check.OfflineNotice{{Text: "the default branch isn't known without CI_DEFAULT_BRANCH, so default_branch_is_forbidden_version adds no version", Unless: []string{"CI_DEFAULT_BRANCH"}}},
			},
		},
		{name: "the default branch allowed never warns", want: want{needs: needs}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := ForbiddenVersions(tt.cfg)
			assert.Equal(t, "forbidden_versions", ck.Name)
			assert.Equal(t, "gitlab.ci.include.forbidden_versions", ck.Policy)
			assert.Equal(t, tt.want, want{needs: ck.Needs, notices: ck.OfflineNotices})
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
	cfg := configci.ForbiddenVersions{ForbiddenVersions: []string{"main"}, DefaultBranchIsForbiddenVersion: true}
	settings := forbiddenVersionsSettings{ForbiddenVersions: []string{"main"}, DefaultBranchIsForbiddenVersion: true}
	ci := &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Includes: []model.IncludeEntry{{Plumber: model.IncludeEntryFacts{Kind: "project", Line: 2}, Location: "/t.yml", Ref: "develop"}}}
	includes := []versionedInclude{{Source: "/t.yml", Version: "develop", File: ".gitlab-ci.yml", Line: 2}}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the project's default branch",
			doc:  &document.Document{CI: ci, Project: &model.Project{DefaultBranch: "develop"}},
			want: want{input: forbiddenVersionsInput{Includes: includes, DefaultBranch: "develop", Config: settings}},
		},
		{
			name: "no project",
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
