package script

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func TestUnsafeVariableExpansion(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Script.UnsafeVariableExpansion
	ck := UnsafeVariableExpansion(cfg)
	assert.Equal(t, "unsafe_variable_expansion", ck.Name)
	assert.Equal(t, "gitlab.ci.script.unsafe_variable_expansion", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.SettingsVariables)}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, unsafeExpansionOf(doc, cfg), got)
}

func TestUnsafeExpansionOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		cfg  configci.UnsafeVariableExpansion
		want string
	}{
		{
			name: "each script line with its job",
			ci: &model.Config{Jobs: []model.Job{
				{Name: "eval", Plumber: model.JobFacts{Scripts: []model.Script{{Text: `eval "$CI_COMMIT_MESSAGE"`, File: ".gitlab-ci.yml", Line: 4}}}},
				{Name: "none"},
			}},
			cfg: configci.UnsafeVariableExpansion{DangerousVariables: []string{"CI_COMMIT_MESSAGE"}, AllowedPatterns: []string{"^echo-safe"}},
			want: `{
				"scripts": [{"job": "eval", "text": "eval \"$CI_COMMIT_MESSAGE\"", "file": ".gitlab-ci.yml", "line": 4}],
				"config": {"dangerous_variables": ["CI_COMMIT_MESSAGE"], "allowed_patterns": ["^echo-safe"]}
			}`,
		},
		{
			name: "no script",
			ci:   &model.Config{},
			want: `{"scripts": [], "config": {"dangerous_variables": [], "allowed_patterns": []}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(unsafeExpansionOf(&document.Document{CI: tt.ci}, tt.cfg))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
