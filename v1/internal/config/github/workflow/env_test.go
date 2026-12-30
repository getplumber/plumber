package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEnv(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "debug_trace"}, jsonKeys(t, Env{}))
}
