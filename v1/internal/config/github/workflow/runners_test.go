package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestRunners(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "authorized_runners"}, configtest.Keys[Runners]())
}
