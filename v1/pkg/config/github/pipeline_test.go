package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPipeline(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "colliding_refs", "debug_trace", "unverified_scripts", "docker_in_docker", "weakened_security_jobs", "authorized_runners"}, jsonKeys(t, Pipeline{}))
	assert.Equal(t, []string{"colliding_refs", "debug_trace", "unverified_scripts", "docker_in_docker", "weakened_security_jobs", "authorized_runners"}, checkNames(pipeline()))
}
