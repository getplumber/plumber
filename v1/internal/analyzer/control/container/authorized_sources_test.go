package container

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorizedSourcesInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		images   []Image
		settings AuthorizedSourcesSettings
		want     string
	}{
		{
			name:     "an official image, and patterns as written",
			images:   []Image{{Ref: "node", Job: "build", File: "ci.yml", Line: 3, Resolved: true}},
			settings: AuthorizedSourcesSettings{TrustedURLs: []string{"docker.io/node:*"}, TrustDockerHubOfficialImages: true},
			want: `{
				"images": [{"ref": "node", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "source": "docker.io/node", "tag": "", "digest": "", "official": true}],
				"config": {"trusted_urls": ["docker.io/node:*"], "trust_docker_hub_official_images": true}
			}`,
		},
		{
			name:   "another registry",
			images: []Image{{Ref: "ghcr.io/acme/app:1", Resolved: true}},
			want: `{
				"images": [{"ref": "ghcr.io/acme/app:1", "job": "", "file": "", "line": 0, "resolved": true, "source": "ghcr.io/acme/app:1", "tag": "1", "digest": "", "official": false}],
				"config": {"trusted_urls": [], "trust_docker_hub_official_images": false}
			}`,
		},
		{
			name:   "an image whose variables aren't resolved has no source",
			images: []Image{{Ref: "$CI_REGISTRY_IMAGE/app:1", Job: "build"}},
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
			data, err := json.Marshal(AuthorizedSourcesInput(tt.images, tt.settings))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
