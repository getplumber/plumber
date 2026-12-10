package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	assert.Equal(t, "3.0", got.Version)
	require.NotNil(t, got.Github)
	require.NotNil(t, got.Gitlab)
	require.NotNil(t, got.Mise)
	assert.Nil(t, got.Analyze.MinPoints, "a default would also gate a run that sets min_score only")
	// Each call returns its own values, so a caller can change them.
	got.Analyze.ScoreProfile = "v3"
	got.Github.Container.ImageMustNotUseForbiddenTags.Tags[0] = "changed"
	got.Mise.Versions.ForbiddenVersions[0] = "changed"
	assert.Equal(t, "v4", Default().Analyze.ScoreProfile)
	assert.Equal(t, "latest", Default().Github.Container.ImageMustNotUseForbiddenTags.Tags[0])
	assert.Equal(t, "latest", Default().Mise.Versions.ForbiddenVersions[0])
}
