package variables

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

func TestOverriddenVariables(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Variables.OverriddenVariables
	ck := OverriddenVariables(cfg)
	assert.Equal(t, "overridden_variables", ck.Name)
	assert.Equal(t, "gitlab.ci.variables.overridden_variables", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, overriddenVariablesOf(doc, cfg), got)
}

func TestOverriddenVariablesOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		cfg  configci.OverriddenVariables
		want string
	}{
		{
			name: "a variable is own when one of the project's files sets it",
			ci: &model.Config{
				Plumber:   model.ConfigFacts{ProjectFiles: []string{".gitlab-ci.yml", "ci/own.yml"}},
				Variables: map[string]model.Variable{"SAST_DISABLED": {Value: "true", Plumber: model.VariableFacts{File: "https://gitlab.com/t/-/raw/main/t.yml", Line: 3}}},
				Jobs:      []model.Job{{Name: "own", Variables: map[string]model.Variable{"SAST_DISABLED": {Value: "true", Plumber: model.VariableFacts{File: "ci/own.yml", Line: 3}}}}},
			},
			cfg: configci.OverriddenVariables{Variables: []string{"SAST_DISABLED"}},
			want: `{
				"variables": [
					{"name": "SAST_DISABLED", "key": "SAST_DISABLED", "value": "true", "job": "", "file": "https://gitlab.com/t/-/raw/main/t.yml", "line": 3, "own": false},
					{"name": "SAST_DISABLED", "key": "SAST_DISABLED", "value": "true", "job": "own", "file": "ci/own.yml", "line": 3, "own": true}
				],
				"config": {"variables": ["SAST_DISABLED"]}
			}`,
		},
		{
			name: "nothing set",
			ci:   &model.Config{},
			want: `{"variables": [], "config": {"variables": []}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(overriddenVariablesOf(&document.Document{CI: tt.ci}, tt.cfg))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
