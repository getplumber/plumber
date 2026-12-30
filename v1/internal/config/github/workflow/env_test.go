package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestEnv(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "debug_trace"}, configtest.Keys[Env]())
}
