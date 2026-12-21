package gitlab

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/control/functions"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestFunctionSources(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().Functions.AuthorizedSources
	ck := functionSources(cfg)
	assert.Equal(t, "authorized_sources", ck.Name)
	assert.Equal(t, "gitlab.functions.authorized_sources", ck.Policy)
	assert.Equal(t, []check.Need{pipeline, check.Optional(project)}, ck.Needs)
	doc := &Document{
		CI: &model.Config{Path: ".gitlab-ci.yml", Jobs: []model.Job{{
			Name:      "build",
			Functions: []model.Function{{Ref: "registry.gitlab.com/acme/greet:1", Kind: model.Remote, File: ".gitlab-ci.yml", Line: 4}},
		}}},
		Project: &model.Project{Path: "acme/app", Host: "gitlab.com", RegistryHost: "registry.gitlab.com"},
	}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	data, err := json.Marshal(got)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"functions": [{"ref": "registry.gitlab.com/acme/greet:1", "job": "build", "file": ".gitlab-ci.yml", "line": 4, "canonical": "registry.gitlab.com/acme/greet:1", "variable": false, "dot_segment": false}],
		"project": {"group": "acme", "hosts": ["gitlab.com", "registry.gitlab.com"]},
		"config": {"trusted_functions": [], "trust_same_group_functions": true}
	}`, string(data))
}

func TestRemoteFunctions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		want []functions.Function
	}{
		{
			name: "local and builtin functions are left out",
			ci: &model.Config{Jobs: []model.Job{{Name: "build", Functions: []model.Function{
				{Ref: "./functions/greet", Kind: "local", File: "ci.yml", Line: 2},
				{Ref: "builtin://greet", Kind: "builtin", File: "ci.yml", Line: 3},
				{Ref: "gitlab.com/acme/tools@v1", Kind: model.Remote, File: "ci.yml", Line: 4},
			}}}},
			want: []functions.Function{{Ref: "gitlab.com/acme/tools@v1", Job: "build", File: "ci.yml", Line: 4}},
		},
		{name: "no function", ci: &model.Config{Jobs: []model.Job{{Name: "build"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, remoteFunctions(tt.ci))
		})
	}
}

func TestProjectOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		project *model.Project
		want    *functions.Project
	}{
		{name: "online", project: &model.Project{Path: "acme/app", Host: "gitlab.com"}, want: &functions.Project{Path: "acme/app", Host: "gitlab.com"}},
		{name: "offline"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, projectOf(tt.project))
		})
	}
}
