package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFunctions(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Functions{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_come_from_authorized_sources"}, jsonKeys(t, Functions{MustComeFromAuthorizedSources: &FunctionMustComeFromAuthorizedSources{}}), "every control set")
}
