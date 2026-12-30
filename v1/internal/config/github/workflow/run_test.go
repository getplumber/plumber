package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestRun(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "script_injection", "env_injection", "unverified_scripts"}, configtest.Keys[Run]())
}
