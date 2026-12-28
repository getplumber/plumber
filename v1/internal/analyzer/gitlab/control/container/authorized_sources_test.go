package container

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestAuthorizedSources(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.ContainerAuthorizedSources{
		Enabled:                      true,
		TrustedURLs:                  []string{"docker.io/library/*"},
		TrustDockerHubOfficialImages: true,
	}
	ck := AuthorizedSources(cfg)
	assert.Equal(t, "authorized_sources", ck.Name)
	assert.Equal(t, "gitlab.container.authorized_sources", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.Variables)}, ck.Needs)
	doc := &document.Document{CI: &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Jobs: []model.Job{{Name: "build", Image: &model.Image{Name: "node", Plumber: model.ImageFacts{Line: 2}}}}}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	data, err := json.Marshal(got)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"config": {"trusted_urls": ["docker.io/library/*"], "trust_docker_hub_official_images": true},
		"images": [{"ref": "node", "job": "build", "file": ".gitlab-ci.yml", "line": 2, "resolved": true, "source": "docker.io/node", "tag": "", "digest": "", "official": true}]
	}`, string(data))
}
