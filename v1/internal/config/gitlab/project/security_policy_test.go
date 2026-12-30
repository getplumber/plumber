package project

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSecurityPolicy(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "source"}, jsonKeys(t, SecurityPolicy{}))
}
