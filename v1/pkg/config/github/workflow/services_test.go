package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestServices(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "docker_in_docker"}, jsonKeys(t, Services{}))
}
