package functions

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorizedSourcesInput(t *testing.T) {
	t.Parallel()
	project := &Project{Path: "Acme/app", Host: "gitlab.com", RegistryHost: "registry.gitlab.com"}
	tests := []struct {
		name      string
		functions []Function
		project   *Project
		settings  AuthorizedSourcesSettings
		want      string
	}{
		{
			name:      "refs and patterns in lower case, the project's group and hosts",
			functions: []Function{{Ref: "Registry.Example.com/trusted/greet:1", Job: "build", File: "ci.yml", Line: 3}},
			project:   project,
			settings:  AuthorizedSourcesSettings{TrustedFunctions: []string{"Registry.Example.com/trusted/*"}, TrustSameGroupFunctions: true},
			want: `{
				"functions": [{"ref": "Registry.Example.com/trusted/greet:1", "job": "build", "file": "ci.yml", "line": 3, "canonical": "registry.example.com/trusted/greet:1", "variable": false, "dot_segment": false}],
				"project": {"group": "acme", "hosts": ["gitlab.com", "registry.gitlab.com"]},
				"config": {"trusted_functions": ["registry.example.com/trusted/*"], "trust_same_group_functions": true}
			}`,
		},
		{
			name: "a variable, a dot segment and an encoded one",
			functions: []Function{
				{Ref: "$CI_REGISTRY/acme/greet:1"},
				{Ref: "registry.gitlab.com/acme/../other/greet:1"},
				{Ref: "registry.gitlab.com/acme/%2E%2E/other/greet:1"},
			},
			want: `{
				"functions": [
					{"ref": "$CI_REGISTRY/acme/greet:1", "job": "", "file": "", "line": 0, "canonical": "$ci_registry/acme/greet:1", "variable": true, "dot_segment": false},
					{"ref": "registry.gitlab.com/acme/../other/greet:1", "job": "", "file": "", "line": 0, "canonical": "registry.gitlab.com/acme/../other/greet:1", "variable": false, "dot_segment": true},
					{"ref": "registry.gitlab.com/acme/%2E%2E/other/greet:1", "job": "", "file": "", "line": 0, "canonical": "registry.gitlab.com/acme/%2e%2e/other/greet:1", "variable": false, "dot_segment": true}
				],
				"project": {"group": "", "hosts": []},
				"config": {"trusted_functions": [], "trust_same_group_functions": false}
			}`,
		},
		{
			name:    "a project without a registry host",
			project: &Project{Path: "acme/app", Host: "gitlab.example.com"},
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
			data, err := json.Marshal(AuthorizedSourcesInput(tt.functions, tt.project, tt.settings))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
