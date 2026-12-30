package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConfig(t *testing.T) {
	t.Parallel()
	got := config()
	assert.Equal(t, "config", got.Name)
	assert.Equal(t, []string{"required", "local_files"}, settingsOf(got))
}
