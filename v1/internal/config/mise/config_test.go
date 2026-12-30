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

func TestConfig(t *testing.T) {
	t.Parallel()
	got := config()
	assert.Equal(t, "config", got.Name)
	assert.Equal(t, []string{"required", "local_files"}, settingsOf(got))
}
