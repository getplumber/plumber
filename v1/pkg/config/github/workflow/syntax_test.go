package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSyntax(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "invalid_workflows"}, jsonKeys(t, Syntax{}))
}
