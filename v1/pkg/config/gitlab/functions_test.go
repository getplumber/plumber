package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFunctions(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "authorized_sources"}, jsonKeys(t, Functions{}))
	assert.Equal(t, []string{"authorized_sources"}, checkNames(functions()))
}
