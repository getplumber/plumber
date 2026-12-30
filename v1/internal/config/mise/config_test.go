package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultConfig(t *testing.T) {
	t.Parallel()
	got := defaultConfig()
	assert.True(t, got.Enabled)
	assert.False(t, got.Required.Enabled)
	assert.True(t, got.LocalFiles.Enabled)
}
