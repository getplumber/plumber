package run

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

func TestAuthorizedFunctions(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Run.AuthorizedFunctions
	ck := AuthorizedFunctions(cfg)
	assert.Equal(t, "authorized_functions", ck.Name)
	assert.Equal(t, "gitlab.ci.run.authorized_functions", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.Project), check.Optional(need.Registry)}, ck.Needs)
	doc := &document.Document{CI: &model.Config{Jobs: []model.Job{{
		Name:    "build",
		Plumber: model.JobFacts{Functions: []model.Function{{Ref: "registry.gitlab.com/acme/greet:1", Kind: model.Remote, File: ".gitlab-ci.yml", Line: 4}}},
	}}}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, functionSourcesOf(doc, cfg), got)
}

func TestFunctionSourcesOf(t *testing.T) {
	t.Parallel()
	project := &model.Project{Path: "Acme/app", Host: "gitlab.com", RegistryHost: "registry.gitlab.com"}
	remote := func(ref string) model.Function {
		return model.Function{Ref: ref, Kind: model.Remote, File: "ci.yml", Line: 3}
	}
	tests := []struct {
		name      string
		functions []model.Function
		project   *model.Project
		cfg       configci.AuthorizedFunctions
		want      string
	}{
		{
			name:      "refs and patterns in lower case, the project's group and hosts",
			functions: []model.Function{remote("Registry.Example.com/trusted/greet:1")},
			project:   project,
			cfg:       configci.AuthorizedFunctions{TrustedFunctions: []string{"Registry.Example.com/trusted/*"}, TrustSameGroupFunctions: true},
			want: `{
				"functions": [{"ref": "Registry.Example.com/trusted/greet:1", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "canonical": "registry.example.com/trusted/greet:1", "variable": false, "dot_segment": false}],
				"project": {"group": "acme", "hosts": ["gitlab.com", "registry.gitlab.com"]},
				"config": {"trusted_functions": ["registry.example.com/trusted/*"], "trust_same_group_functions": true}
			}`,
		},
		{
			name: "local and builtin functions are left out; a variable, a dot segment and an encoded one are marked",
			functions: []model.Function{
				{Ref: "./functions/greet", Kind: "local"},
				{Ref: "builtin://greet", Kind: "builtin"},
				remote("$CI_REGISTRY/acme/greet:1"),
				remote("registry.gitlab.com/acme/../other/greet:1"),
				remote("registry.gitlab.com/acme/%2E%2E/other/greet:1"),
				remote("gitlab.com/acme/..%2Fother/greet@v1"),
				remote(`gitlab.com/acme/..\\evil/greet@v1`),
				{Ref: "!reference [.gone, func]", Kind: model.Remote, File: "ci.yml", Line: 4, Unresolved: true},
			},
			want: `{
				"functions": [
					{"ref": "$CI_REGISTRY/acme/greet:1", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "canonical": "$ci_registry/acme/greet:1", "variable": true, "dot_segment": false},
					{"ref": "registry.gitlab.com/acme/../other/greet:1", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "canonical": "registry.gitlab.com/acme/../other/greet:1", "variable": false, "dot_segment": true},
					{"ref": "registry.gitlab.com/acme/%2E%2E/other/greet:1", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "canonical": "registry.gitlab.com/acme/%2e%2e/other/greet:1", "variable": false, "dot_segment": true},
					{"ref": "gitlab.com/acme/..%2Fother/greet@v1", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "canonical": "gitlab.com/acme/..%2fother/greet@v1", "variable": false, "dot_segment": true},
					{"ref": "gitlab.com/acme/..\\\\evil/greet@v1", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "canonical": "gitlab.com/acme/..\\\\evil/greet@v1", "variable": false, "dot_segment": true},
					{"ref": "!reference [.gone, func]", "job": "build", "file": "ci.yml", "line": 4, "resolved": false, "canonical": "!reference [.gone, func]", "variable": false, "dot_segment": false}
				],
				"project": {"group": "", "hosts": []},
				"config": {"trusted_functions": [], "trust_same_group_functions": false}
			}`,
		},
		{
			name:    "a project without a registry host",
			project: &model.Project{Path: "acme/app", Host: "gitlab.example.com"},
			want: `{
				"functions": [],
				"project": {"group": "acme", "hosts": ["gitlab.example.com"]},
				"config": {"trusted_functions": [], "trust_same_group_functions": false}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{CI: &model.Config{Jobs: []model.Job{{Name: "build", Plumber: model.JobFacts{Functions: tt.functions}}}}, Project: tt.project}
			data, err := json.Marshal(functionSourcesOf(doc, tt.cfg))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
