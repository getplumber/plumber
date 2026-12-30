package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRun(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "authorized_functions"}, jsonKeys(t, Run{}))
}
