package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainer(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "forbidden_tags", "authorized_sources"}, jsonKeys(t, Container{}))
}

func TestContainerAuthorizedSourcesWithDefaults(t *testing.T) {
	t.Parallel()
	defaults := defaultContainer().AuthorizedSources.TrustedURLs
	type want struct {
		contains []string
		count    int
	}
	tests := []struct {
		name     string
		settings ContainerAuthorizedSources
		want     want
	}{
		{
			name:     "with the defaults, the lists are joined once",
			settings: ContainerAuthorizedSources{IncludePlumberDefaults: true, TrustedURLs: []string{"registry.example.com/*", "docker.io/library/*"}},
			want:     want{contains: []string{"registry.example.com/*", "docker.io/library/*", "mcr.microsoft.com/*"}, count: len(defaults) + 1},
		},
		{
			name:     "without the defaults, the list alone",
			settings: ContainerAuthorizedSources{TrustedURLs: []string{"registry.example.com/*"}},
			want:     want{contains: []string{"registry.example.com/*"}, count: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.settings.WithDefaults().TrustedURLs
			assert.Subset(t, got, tt.want.contains)
			assert.Len(t, got, tt.want.count)
		})
	}
}
