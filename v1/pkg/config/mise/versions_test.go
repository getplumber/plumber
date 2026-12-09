package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestVersions checks the JSON of Versions and its default.
func TestVersions(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false}`, jsonOf(t, Versions{}))
	got := defaultVersions()
	assert.True(t, got.Enabled)
	assert.Contains(t, got.ForbiddenVersions, "latest")
}
