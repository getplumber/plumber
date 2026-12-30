package protection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

func TestTags(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
	}
	tests := []struct {
		name string
		cfg  configproject.ProtectedTags
		want want
	}{
		{
			name: "all tags: the jobs that run on tags count, so the pipeline too",
			want: want{name: "tags", policy: "gitlab.project.protection.tags", needs: []check.Need{need.ProtectedTags, need.Tags, check.Optional(need.Pipeline)}},
		},
		{
			name: "named patterns: the tags only",
			cfg:  configproject.ProtectedTags{NamePatterns: []string{"v*"}},
			want: want{name: "tags", policy: "gitlab.project.protection.tags", needs: []check.Need{need.ProtectedTags, need.Tags}},
		},
		{
			name: "a pattern that is only the refs/tags/ prefix names no tag",
			cfg:  configproject.ProtectedTags{NamePatterns: []string{"refs/tags/"}},
			want: want{name: "tags", policy: "gitlab.project.protection.tags", needs: []check.Need{need.ProtectedTags, need.Tags, check.Optional(need.Pipeline)}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Tags(tt.cfg)
			_, err := ck.Input(&document.Document{CI: &model.Config{}})
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs})
		})
	}
}

func TestTagsOf(t *testing.T) {
	t.Parallel()
	cfg := configproject.ProtectedTags{NamePatterns: []string{"refs/tags/v*"}, RequireCreationRestricted: true}
	type want struct {
		input tagsInput
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the tags, the rules and the jobs that say when they run",
			doc: &document.Document{
				Tags:     []string{"v1"},
				TagRules: []model.TagRule{{Pattern: "**"}},
				CI: &model.Config{Jobs: []model.Job{
					{Name: "build"},
					{Name: "release", Only: []string{"tags"}},
					{Name: "publish", Rules: []model.Rule{{If: "$CI_COMMIT_TAG"}}},
				}},
			},
			want: want{input: tagsInput{
				Patterns: []string{"v*"},
				Tags:     []string{"v1"},
				Rules:    []model.TagRule{{Pattern: "**"}},
				Jobs:     []tagJob{{Only: []string{"tags"}}, {Rules: []model.Rule{{If: "$CI_COMMIT_TAG"}}}},
				Config:   cfg,
			}},
		},
		{name: "nothing read", doc: &document.Document{CI: &model.Config{}}, want: want{input: tagsInput{Patterns: []string{"v*"}, Tags: []string{}, Rules: []model.TagRule{}, Jobs: []tagJob{}, Config: cfg}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{input: tagsOf(tt.doc, cfg)})
		})
	}
}
