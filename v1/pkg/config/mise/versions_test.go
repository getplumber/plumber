package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVersions(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false}`, jsonOf(t, Versions{}))
	got := defaultVersions()
	assert.True(t, got.Enabled)
	assert.Contains(t, got.ForbiddenVersions, "latest")
	assert.Equal(t, "versions", versions().Name)
}
