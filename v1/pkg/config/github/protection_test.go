package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtection(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Protection{}), "every control left out")
	assert.ElementsMatch(t, []string{"branch_must_be_protected", "tag_must_be_protected"}, jsonKeys(t, Protection{BranchMustBeProtected: &BranchMustBeProtected{}, TagMustBeProtected: &TagMustBeProtected{}}), "every control set")
}
