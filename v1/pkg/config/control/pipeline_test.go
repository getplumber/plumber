package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPipeline(t *testing.T) {
	t.Parallel()
	got := Pipeline(Check{Name: "extra"})
	assert.Equal(t, "pipeline", got.Name)
	var names []string
	for _, check := range got.Checks {
		names = append(names, check.Name)
	}
	assert.Equal(t, []string{"colliding_refs", "debug_trace", "unverified_scripts", "docker_in_docker", "weakened_security_jobs", "authorized_runners", "extra"}, names)
}
