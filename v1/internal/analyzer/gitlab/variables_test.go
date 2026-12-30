package gitlab

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func projectWith(permissions string) route {
	return route{body: `{"id": 1, "default_branch": "main", "namespace": {"kind": "group", "full_path": "g/s"}, "permissions": ` + permissions + `}`}
}

const (
	projectVars = "/api/v4/projects/1/variables?page=1&per_page=100"
	topVars     = "/api/v4/groups/g/variables?page=1&per_page=100"
	subVars     = "/api/v4/groups/g%2Fs/variables?page=1&per_page=100"
)

func TestReaderVariables(t *testing.T) {
	t.Parallel()
	forbidden := route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}
	type want struct {
		variables map[string]model.Variable
		requests  []string
		reason    string
		degraded  []report.Degradation
	}
	tests := []struct {
		name      string
		routes    map[string]route
		anonymous bool
		want      want
	}{
		{
			name:      "no token: the list says that they aren't read",
			routes:    map[string]route{projectPath: projectWith(`null`)},
			anonymous: true,
			want: want{
				variables: map[string]model.Variable{}, reason: "needs a token",
				degraded: []report.Degradation{{Subject: "the CI/CD variables of project g/p", Reason: "needs a token"}},
			},
		},
		{
			name:   "no membership: GitLab refuses",
			routes: map[string]route{projectPath: projectWith(`null`), projectVars: forbidden},
			want:   want{variables: map[string]model.Variable{}, requests: []string{projectVars}, reason: "missing right"},
		},
		{
			name: "an administrator without a membership: GitLab answers",
			routes: map[string]route{
				projectPath: projectWith(`{"project_access": null, "group_access": null}`),
				projectVars: {body: `[{"key": "A", "value": "1", "variable_type": "env_var", "environment_scope": "*"}]`},
			},
			want: want{variables: map[string]model.Variable{"A": {Value: "1"}}, requests: []string{projectVars}},
		},
		{
			name:   "developer: nothing read",
			routes: map[string]route{projectPath: projectWith(`{"project_access": {"access_level": 30}}`)},
			want:   want{variables: map[string]model.Variable{}, reason: "missing right"},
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
				reason:    "missing right",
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
			name: "a failed read of the project's variables",
			routes: map[string]route{
				projectPath: projectWith(`{"project_access": {"access_level": 40}}`),
				projectVars: {status: http.StatusBadRequest, body: `{"message": "bad"}`},
			},
			want: want{
				variables: map[string]model.Variable{}, requests: []string{projectVars}, reason: "call failed (400)",
				degraded: []report.Degradation{{Subject: "the CI/CD variables of project g/p", Reason: "call failed (400)"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.routes[commitPath] = route{body: `{"id": "abc"}`}
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			r := testReader(t, srv, &logs)
			r.degraded, r.s.Anonymous = &analyzer.Degraded{}, tt.anonymous
			project, err := r.projectVariables(t.Context())
			why := ""
			if err != nil {
				why = reason(err)
			}
			variables := r.variables(t.Context(), func() []*gitlab.ProjectVariable { return project })
			assert.Equal(t, tt.want.variables, variables)
			assert.Equal(t, tt.want.reason, why)
			assert.Equal(t, tt.want.degraded, r.degraded.List())
			assert.ElementsMatch(t, append([]string{projectPath, commitPath}, tt.want.requests...), got.get())
		})
	}
}

func TestSettingsVariables(t *testing.T) {
	t.Parallel()
	type want struct {
		variables []model.SettingsVariable
	}
	tests := []struct {
		name string
		list []*gitlab.ProjectVariable
		want want
	}{
		{
			name: "the flags, never the value",
			list: []*gitlab.ProjectVariable{
				{Key: "TOKEN", Value: "secret", VariableType: gitlab.EnvVariableType, EnvironmentScope: "*", Protected: true},
				{Key: "KUBECONFIG", Value: "x", VariableType: gitlab.FileVariableType, EnvironmentScope: "production", Masked: true},
			},
			want: want{variables: []model.SettingsVariable{
				{Name: "TOKEN", Type: "env_var", Environment: "*", Protected: true},
				{Name: "KUBECONFIG", Type: "file", Environment: "production", Masked: true},
			}},
		},
		{name: "none", want: want{variables: []model.SettingsVariable{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{variables: settingsVariables(tt.list)})
		})
	}
}
