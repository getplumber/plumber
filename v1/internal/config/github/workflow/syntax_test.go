package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestSyntax(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "invalid_workflows"}, configtest.Keys[Syntax]())
}
