package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestVariables checks the JSON keys of Variables: each is the name of a
// control, the last part of its path.
func TestVariables(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Variables{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_be_protected", "must_be_masked"}, jsonKeys(t, Variables{MustBeProtected: &MustBeProtected{}, MustBeMasked: &MustBeMasked{}}), "every control set")
}
