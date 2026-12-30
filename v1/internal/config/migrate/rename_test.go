package migrate

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSnakeCase(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		name string
		key  string
		want want
	}{
		{name: "one word", key: "trustedUrls", want: want{key: "trusted_urls"}},
		{name: "three words", key: "includePlumberDefaults", want: want{key: "include_plumber_defaults"}},
		{name: "five words", key: "trustDockerHubOfficialImages", want: want{key: "trust_docker_hub_official_images"}},
		{name: "lower case", key: "enabled", want: want{key: "enabled"}},
		{name: "already snake", key: "exempt_packages", want: want{key: "exempt_packages"}},
		{name: "digit then upper", key: "v2Key", want: want{key: "v2_key"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.key, snakeCase(tt.key))
		})
	}
}

func TestV1Key(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		name string
		key  string
		want want
	}{
		{name: "renamed field", key: "containerImagesMustBePinnedByDigest", want: want{key: "must_be_pinned_by_digest"}},
		{name: "rule", key: "trustedUrls", want: want{key: "trusted_urls"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.key, v1Key(tt.key))
		})
	}
}
