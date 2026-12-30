package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefault(t *testing.T) {
	t.Parallel()
	got := Default()
	assert.False(t, got.Enabled, "the mise block is off by default")
	assert.Equal(t, []string{}, got.ExemptPackages)
	assert.Equal(t, []string{}, got.ExemptPaths)
	got.Versions.ForbiddenVersions.Versions[0] = "changed"
	assert.Equal(t, "latest", Default().Versions.ForbiddenVersions.Versions[0])
}
