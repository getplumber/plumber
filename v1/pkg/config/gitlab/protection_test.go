package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestProtection checks the JSON keys of Protection: each is the name of a
// control, the last part of its path.
func TestProtection(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Protection{}), "every control left out")
	assert.ElementsMatch(t, []string{"branch_must_be_protected", "tag_must_be_protected"}, jsonKeys(t, Protection{BranchMustBeProtected: &BranchMustBeProtected{}, TagMustBeProtected: &TagMustBeProtected{}}), "every control set")
}
