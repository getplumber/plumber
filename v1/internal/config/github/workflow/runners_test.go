package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRunners(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "authorized_runners"}, jsonKeys(t, Runners{}))
}
