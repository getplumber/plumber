package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestComponents checks the JSON keys of Components: each is the name of a
// control, the last part of its path.
func TestComponents(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Components{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_come_from_authorized_sources"}, jsonKeys(t, Components{MustComeFromAuthorizedSources: &ComponentMustComeFromAuthorizedSources{}}), "every control set")
}
