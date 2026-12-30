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
	assert.Equal(t, Analyze{}, got.Analyze)
	got.Github.Workflow.Container.ForbiddenTags.Tags[0] = "changed"
	got.Mise.Versions.ForbiddenVersions.Versions[0] = "changed"
	assert.Equal(t, "latest", Default().Github.Workflow.Container.ForbiddenTags.Tags[0])
	assert.Equal(t, "latest", Default().Mise.Versions.ForbiddenVersions.Versions[0])
}
