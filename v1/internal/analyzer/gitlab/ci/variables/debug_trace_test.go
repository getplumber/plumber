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

func TestDebugTrace(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Variables.DebugTrace
	ck := DebugTrace(cfg)
	assert.Equal(t, "debug_trace", ck.Name)
	assert.Equal(t, "gitlab.ci.variables.debug_trace", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, debugTraceOf(doc, cfg), got)
}

func TestDebugTraceOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		cfg  configci.DebugTrace
		want string
	}{
		{
			name: "job and root variables, keyed in upper case, with the forbidden names in upper case",
			ci: &model.Config{
				Variables: map[string]model.Variable{"CI_DEBUG_SERVICES": {Value: "true", Plumber: model.VariableFacts{File: ".gitlab-ci.yml", Line: 2}}},
				Jobs:      []model.Job{{Name: "on", Variables: map[string]model.Variable{"ci_debug_trace": {Value: " Yes ", Plumber: model.VariableFacts{File: "ci/a.yml", Line: 7}}}}},
			},
			cfg: configci.DebugTrace{ForbiddenVariables: []string{"ci_debug_trace"}},
			want: `{
				"variables": [
					{"name": "CI_DEBUG_SERVICES", "key": "CI_DEBUG_SERVICES", "value": "true", "job": "", "file": ".gitlab-ci.yml", "line": 2, "own": false},
					{"name": "ci_debug_trace", "key": "CI_DEBUG_TRACE", "value": " Yes ", "job": "on", "file": "ci/a.yml", "line": 7, "own": false}
				],
				"config": {"forbidden_variables": ["CI_DEBUG_TRACE"]}
			}`,
		},
		{
			name: "nothing set",
			ci:   &model.Config{},
			want: `{"variables": [], "config": {"forbidden_variables": []}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(debugTraceOf(&document.Document{CI: tt.ci}, tt.cfg))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
