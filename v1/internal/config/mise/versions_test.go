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
