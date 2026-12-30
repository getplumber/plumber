package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultTasks(t *testing.T) {
	t.Parallel()
	got := defaultTasks()
	assert.True(t, got.Enabled, "turning its check on is enough")
	assert.Equal(t, RequiredTasks{Required: []string{}}, got.RequiredTasks)
}
