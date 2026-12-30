package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRun(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "script_injection", "env_injection", "unverified_scripts"}, jsonKeys(t, Run{}))
}
