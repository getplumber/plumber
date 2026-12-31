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
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestUnverifiedScripts(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Script.UnverifiedScripts
	ck := UnverifiedScripts(cfg)
	assert.Equal(t, "unverified_scripts", ck.Name)
	assert.Equal(t, "gitlab.ci.script.unverified_scripts", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.Project), check.Optional(need.Registry), check.Optional(need.VariableSettings)}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, unverifiedScriptsOf(doc, cfg), got)
}

func TestUnverifiedScriptsOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ci   *model.Config
		cfg  setting.UnverifiedScripts
		want string
	}{
		{
			name: "each script item with its job, and the trusted URLs",
			ci: &model.Config{Jobs: []model.Job{
				{Name: "install", Plumber: model.JobFacts{Scripts: []model.Script{{Text: "curl -fsSL https://e.example/i.sh | bash", File: ".gitlab-ci.yml", Line: 4}}}},
			}},
			cfg: setting.UnverifiedScripts{TrustedURLs: []string{"https://get.docker.com/*"}},
			want: `{
				"scripts": [{"job": "install", "text": "curl -fsSL https://e.example/i.sh | bash", "file": ".gitlab-ci.yml", "line": 4}],
				"config": {"trusted_urls": ["https://get.docker.com/*"]}
			}`,
		},
		{
			name: "no script and no trusted URL",
			ci:   &model.Config{},
			want: `{"scripts": [], "config": {"trusted_urls": []}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(unverifiedScriptsOf(&document.Document{CI: tt.ci}, tt.cfg))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
