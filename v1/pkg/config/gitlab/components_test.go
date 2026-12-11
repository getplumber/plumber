package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestComponents(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "authorized_sources"}, jsonKeys(t, Components{}))
	assert.Equal(t, []string{"authorized_sources"}, checkNames(components()))
}
