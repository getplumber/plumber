package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtection(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "branches", "tags"}, jsonKeys(t, Protection{}))
	assert.Equal(t, []string{"branches", "tags"}, checkNames(protection()))
}
