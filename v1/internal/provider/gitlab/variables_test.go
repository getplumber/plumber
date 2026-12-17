package gitlab

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci/model"
)

func projectWith(permissions string) route {
	return route{body: `{"id": 1, "default_branch": "main", "namespace": {"kind": "group", "full_path": "g/s"}, "permissions": ` + permissions + `}`}
}

const (
	projectVars = "/api/v4/projects/1/variables?page=1&per_page=100"
	topVars     = "/api/v4/groups/g/variables?page=1&per_page=100"
	subVars     = "/api/v4/groups/g%2Fs/variables?page=1&per_page=100"
)

func TestSessionVariables(t *testing.T) {
	t.Parallel()
	forbidden := route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
	type want struct {
		variables map[string]model.Variable
		requests  []string
		log       string
	}
	tests := []struct {
		name   string
		routes map[string]route
		want   want
	}{
		{
			name:   "no membership: nothing read",
			routes: map[string]route{projectPath: projectWith(`null`)},
			want:   want{variables: map[string]model.Variable{}},
		},
		{
			name:   "developer: nothing read",
			routes: map[string]route{projectPath: projectWith(`{"project_access": {"access_level": 30}}`)},
			want:   want{variables: map[string]model.Variable{}},
		},
		{
			name: "project maintainer: the project's, the unusable ones left out",
			routes: map[string]route{
				projectPath: projectWith(`{"project_access": {"access_level": 40}}`),
				projectVars: {body: `[
				  {"key": "REGISTRY", "value": "r.example.com", "variable_type": "env_var", "environment_scope": "*"},
				  {"key": "RAW", "value": "$X", "variable_type": "env_var", "environment_scope": "*", "raw": true},
				  {"key": "EMPTY", "value": "", "variable_type": "env_var", "environment_scope": "*"},
				  {"key": "FILE", "value": "f", "variable_type": "file", "environment_scope": "*"},
				  {"key": "PROD", "value": "p", "variable_type": "env_var", "environment_scope": "production"},
				  {"key": "PROTECTED", "value": "p", "variable_type": "env_var", "environment_scope": "*", "protected": true},
				  {"key": "MASKED", "value": "secret", "variable_type": "env_var", "environment_scope": "*", "masked": true},
				  {"key": "HIDDEN", "value": "secret", "variable_type": "env_var", "environment_scope": "*", "hidden": true}
				]`},
			},
			want: want{
				variables: map[string]model.Variable{"REGISTRY": {Value: "r.example.com"}, "RAW": {Value: "$X", Raw: true}},
				requests:  []string{projectVars},
			},
		},
		{
			name: "group owner: each ancestor group, then the project, in order of precedence",
			routes: map[string]route{
				projectPath: projectWith(`{"group_access": {"access_level": 50}}`),
				topVars:     {body: `[{"key": "A", "value": "top", "environment_scope": "*"}, {"key": "B", "value": "top", "environment_scope": "*"}]`},
				subVars:     {body: `[{"key": "B", "value": "sub", "environment_scope": "*"}, {"key": "C", "value": "sub", "environment_scope": "*"}]`},
				projectVars: {body: `[{"key": "C", "value": "project", "environment_scope": "*"}]`},
			},
			want: want{
				variables: map[string]model.Variable{"A": {Value: "top"}, "B": {Value: "sub"}, "C": {Value: "project"}},
				requests:  []string{topVars, subVars, projectVars},
			},
		},
		{
			name: "a group the token can't read is left out",
			routes: map[string]route{
				projectPath: projectWith(`{"group_access": {"access_level": 40}}`),
				topVars:     forbidden,
				subVars:     {body: `[{"key": "B", "value": "sub", "environment_scope": "*"}]`},
				projectVars: forbidden,
			},
			want: want{
				variables: map[string]model.Variable{"B": {Value: "sub"}},
				requests:  []string{topVars, subVars, projectVars},
			},
		},
		{
			name: "pages",
			routes: map[string]route{
				projectPath: projectWith(`{"project_access": {"access_level": 50}}`),
				projectVars: {body: `[{"key": "A", "value": "1", "environment_scope": "*"}]`, header: map[string]string{"X-Next-Page": "2"}},
				"/api/v4/projects/1/variables?page=2&per_page=100": {body: `[{"key": "B", "value": "2", "environment_scope": "*"}]`},
			},
			want: want{
				variables: map[string]model.Variable{"A": {Value: "1"}, "B": {Value: "2"}},
				requests:  []string{projectVars, "/api/v4/projects/1/variables?page=2&per_page=100"},
			},
		},
		{
			name: "a failed read other than a refusal is logged",
			routes: map[string]route{
				projectPath: projectWith(`{"project_access": {"access_level": 40}}`),
				projectVars: {status: http.StatusBadRequest, body: `{"message": "bad"}`},
			},
			want: want{variables: map[string]model.Variable{}, requests: []string{projectVars}, log: "project g/p: CI/CD variables not read"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.routes[commitPath("main")] = route{body: `{"id": "abc"}`}
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			c := testClient(srv, &logs, "")
			s, err := c.session(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tt.want.variables, s.variables(t.Context()))
			assert.ElementsMatch(t, append([]string{projectPath, commitPath("main")}, tt.want.requests...), got.get())
			if tt.want.log != "" {
				assert.Contains(t, logs.String(), tt.want.log)
			}
		})
	}
}
