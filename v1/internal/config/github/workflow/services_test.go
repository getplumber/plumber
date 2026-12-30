package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestServices(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "docker_in_docker"}, configtest.Keys[Services]())
}
