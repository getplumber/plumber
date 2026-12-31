package protection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestTags(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
	}
	tests := []struct {
		name string
		want want
	}{
		{name: "the workflows say when tags are used", want: want{name: "tags", policy: "github.repository.protection.tags", needs: []check.Need{need.Workflows, need.Rulesets, need.Tags}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Tags(setting.ProtectedTags{})
			_, err := ck.Input(&document.Document{})
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs})
		})
	}
}

func TestTagsOf(t *testing.T) {
	t.Parallel()
	cfg := setting.ProtectedTags{NamePatterns: []string{"refs/tags/v*"}}
	named := model.Ruleset{Enforcement: "ACTIVE", Conditions: model.RulesetConditions{RefName: &model.NameCondition{Include: []string{"~ALL"}, Exclude: []string{"refs/tags/x"}}}}
	type want struct {
		input tagsInput
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the tags, the rulesets and the triggers",
			doc: &document.Document{
				Tags: []string{"v1"}, Rulesets: []model.Ruleset{named, {}},
				Workflows: []*model.Workflow{{On: model.On{"release": {}}}},
			},
			want: want{input: tagsInput{
				Patterns: []string{"v*"}, Tags: []string{"v1"}, Config: cfg, Triggers: []model.On{{"release": {}}},
				Rulesets: []tagRuleset{
					{Enforcement: "ACTIVE", Rules: []model.RepositoryRule{}, Names: []string{"~ALL"}, Include: []string{"**"}, Exclude: []string{"x"}},
					{Rules: []model.RepositoryRule{}, Names: []string{}, Include: []string{}, Exclude: []string{}},
				},
			}},
		},
		{
			name: "nothing read",
			doc:  &document.Document{},
			want: want{input: tagsInput{Patterns: []string{"v*"}, Tags: []string{}, Rulesets: []tagRuleset{}, Triggers: []model.On{}, Config: cfg}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{input: tagsOf(tt.doc, cfg)})
		})
	}
}

func TestTagGlobs(t *testing.T) {
	t.Parallel()
	type want struct {
		globs []string
	}
	tests := []struct {
		name     string
		patterns []string
		want     want
	}{
		{name: "none", want: want{globs: []string{}}},
		{name: "a pattern that isn't a glob left out", patterns: []string{"v[1", "v2"}, want: want{globs: []string{"v2"}}},
		{name: "the refs/tags/ prefix left out", patterns: []string{"~ALL", "refs/tags/v*"}, want: want{globs: []string{"**", "v*"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.globs, tagGlobs(tt.patterns))
		})
	}
}

func TestTagGlob(t *testing.T) {
	t.Parallel()
	type want struct {
		glob string
	}
	tests := []struct {
		name    string
		pattern string
		want    want
	}{
		{name: "every tag", pattern: "~ALL", want: want{glob: "**"}},
		{name: "every tag as a pattern", pattern: "**/*", want: want{glob: "**"}},
		{name: "directories at any depth", pattern: "rel/**/**/*", want: want{glob: "rel/{**/,}{**/,}*"}},
		{name: "stars inside a name keep the slash", pattern: "v**/*", want: want{glob: "v**/*"}},
		{name: "braces are characters for GitHub", pattern: "v{1}", want: want{glob: `v\{1\}`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.glob, tagGlob(tt.pattern))
		})
	}
}
