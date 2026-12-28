package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultVersions(t *testing.T) {
	t.Parallel()
	got := defaultVersions()
	assert.True(t, got.Enabled)
	assert.True(t, got.ForbiddenVersions.Enabled)
	assert.Contains(t, got.ForbiddenVersions.Versions, "latest")
}

func TestVersions(t *testing.T) {
	t.Parallel()
	got := versions()
	assert.Equal(t, "versions", got.Name)
	assert.Equal(t, []string{"forbidden_versions"}, settingsOf(got))
}
