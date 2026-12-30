package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVariables(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "debug_trace", "overridden_variables"}, jsonKeys(t, Variables{}))
}
