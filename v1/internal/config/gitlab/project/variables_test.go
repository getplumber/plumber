package project

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVariables(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "protected", "masked"}, jsonKeys(t, Variables{}))
}
