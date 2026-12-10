package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestFunctions checks the JSON keys of Functions: each is the name of a
// control, the last part of its path.
func TestFunctions(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Functions{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_come_from_authorized_sources"}, jsonKeys(t, Functions{MustComeFromAuthorizedSources: &FunctionMustComeFromAuthorizedSources{}}), "every control set")
}
