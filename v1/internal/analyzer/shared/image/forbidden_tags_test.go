package image

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestForbiddenTagsInput(t *testing.T) {
	t.Parallel()
	node := Image{Ref: "node", Job: "build", File: "ci.yml", Line: 3, Resolved: true}
	tests := []struct {
		name     string
		images   []Image
		settings setting.ForbiddenTags
		want     string
	}{
		{
			name:     "an untagged image keeps no tag, and patterns get their canonical form",
			images:   []Image{node},
			settings: setting.ForbiddenTags{Tags: []string{"latest"}, MustBePinnedByDigest: true, ExemptImages: []string{"debian", "ghcr.io/*"}},
			want: `{
				"images": [{"ref": "node", "job": "build", "file": "ci.yml", "line": 3, "resolved": true, "tag": "", "digest": "", "repository": "docker.io/library/node"}],
				"config": {"tags": ["latest"], "must_be_pinned_by_digest": true, "exempt_images": ["docker.io/library/debian", "ghcr.io/*"]}
			}`,
		},
		{
			name:   "a tag and a digest",
			images: []Image{{Ref: "node:22", Resolved: true}, {Ref: "ghcr.io/acme/app@sha256:ab", Resolved: true}},
			want: `{
				"images": [
					{"ref": "node:22", "job": "", "file": "", "line": 0, "resolved": true, "tag": "22", "digest": "", "repository": "docker.io/library/node"},
					{"ref": "ghcr.io/acme/app@sha256:ab", "job": "", "file": "", "line": 0, "resolved": true, "tag": "", "digest": "sha256:ab", "repository": "ghcr.io/acme/app"}
				],
				"config": {"tags": [], "must_be_pinned_by_digest": false, "exempt_images": []}
			}`,
		},
		{
			name:   "an image whose variables aren't resolved isn't parsed",
			images: []Image{{Ref: "${{ matrix.image }}", Job: "build"}},
			want: `{
				"images": [{"ref": "${{ matrix.image }}", "job": "build", "file": "", "line": 0, "resolved": false, "tag": "", "digest": "", "repository": ""}],
				"config": {"tags": [], "must_be_pinned_by_digest": false, "exempt_images": []}
			}`,
		},
		{
			name: "no image, no setting: empty lists, not null",
			want: `{"images": [], "config": {"tags": [], "must_be_pinned_by_digest": false, "exempt_images": []}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(ForbiddenTagsInput(tt.images, tt.settings))
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}
