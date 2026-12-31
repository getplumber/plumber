package image

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
	"github.com/getplumber/plumber/v1/internal/glob"
)

func TestAuthorizedSources(t *testing.T) {
	t.Parallel()
	cfg := configci.AuthorizedSources{
		Enabled:                      true,
		TrustedURLs:                  []string{"docker.io/library/*"},
		TrustDockerHubOfficialImages: true,
	}
	ck := AuthorizedSources(cfg)
	assert.Equal(t, "authorized_sources", ck.Name)
	assert.Equal(t, "gitlab.ci.image.authorized_sources", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.VariableValues)}, ck.Needs)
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

func TestAuthorizedSourcesInputOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		images   []sharedimage.Image
		settings configci.AuthorizedSources
		want     string
	}{
		{
			name:     "an official image, and patterns as written",
			images:   []sharedimage.Image{{Ref: "node", Job: "build", File: "ci.yml", Line: 3, Resolved: true}},
			settings: configci.AuthorizedSources{TrustedURLs: []string{"docker.io/node:*"}, TrustDockerHubOfficialImages: true},
			want: `{
				"images": [{"ref": "node", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "source": "docker.io/node", "tag": "", "digest": "", "official": true}],
				"config": {"trusted_urls": ["docker.io/node:*"], "trust_docker_hub_official_images": true}
			}`,
		},
		{
			name:     "a pattern without a registry also gets Docker Hub's",
			settings: configci.AuthorizedSources{TrustedURLs: []string{"acme/*"}},
			want:     `{"images": [], "config": {"trusted_urls": ["acme/*", "docker.io/acme/*"], "trust_docker_hub_official_images": false}}`,
		},
		{
			name:   "another registry",
			images: []sharedimage.Image{{Ref: "ghcr.io/acme/app:1", Resolved: true}},
			want: `{
				"images": [{"ref": "ghcr.io/acme/app:1", "job": "", "file": "", "line": 0, "resolved": true, "source": "ghcr.io/acme/app:1", "tag": "1", "digest": "", "official": false}],
				"config": {"trusted_urls": [], "trust_docker_hub_official_images": false}
			}`,
		},
		{
			name:   "an image whose variables aren't resolved has no source",
			images: []sharedimage.Image{{Ref: "$CI_REGISTRY_IMAGE/app:1", Job: "build"}},
			want: `{
				"images": [{"ref": "$CI_REGISTRY_IMAGE/app:1", "job": "build", "file": "", "line": 0, "resolved": false, "source": "", "tag": "", "digest": "", "official": false}],
				"config": {"trusted_urls": [], "trust_docker_hub_official_images": false}
			}`,
		},
		{
			name: "no image, no setting: empty lists, not null",
			want: `{"images": [], "config": {"trusted_urls": [], "trust_docker_hub_official_images": false}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(authorizedSourcesInputOf(tt.images, tt.settings))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}

func TestAuthorizedSourcesDefaultPatterns(t *testing.T) {
	t.Parallel()
	patterns := sharedimage.SourcePatterns(configci.Default().Image.AuthorizedSources.TrustedURLs)
	seen := map[string]bool{}
	for _, pattern := range patterns {
		assert.False(t, seen[pattern], "%s is in the list twice", pattern)
		seen[pattern] = true
		if strings.Contains(pattern, "$") {
			continue
		}
		source, _ := sharedimage.SourceOf(strings.ReplaceAll(pattern, "*", "x"))
		expression, err := glob.Regexp(pattern)
		require.NoError(t, err)
		assert.Regexp(t, expression, source, "%s matches no image", pattern)
	}
}
