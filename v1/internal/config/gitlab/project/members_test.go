package project

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMembers(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "quota"}, jsonKeys(t, Members{}))
}
