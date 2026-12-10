package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVariables(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Variables{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_be_protected", "must_be_masked"}, jsonKeys(t, Variables{MustBeProtected: &MustBeProtected{}, MustBeMasked: &MustBeMasked{}}), "every control set")
}
