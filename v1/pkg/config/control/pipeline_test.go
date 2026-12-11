package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPipeline(t *testing.T) {
	t.Parallel()
	checks := []Check{{Name: "one"}, {Name: "two"}}
	got := Pipeline(checks...)
	assert.Equal(t, "pipeline", got.Name)
	assert.NotEmpty(t, got.Description)
	assert.Equal(t, checks, got.Checks)
}

func TestPipelineChecks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		check Check
		name  string
		id    string
	}{
		{check: CollidingRefs(), name: "colliding_refs", id: "CTRL-402"},
		{check: DebugTrace(), name: "debug_trace", id: "CTRL-203"},
		{check: UnverifiedScripts(), name: "unverified_scripts", id: "CTRL-411"},
		{check: DockerInDocker(), name: "docker_in_docker", id: "CTRL-412"},
		{check: WeakenedSecurityJobs(), name: "weakened_security_jobs", id: "CTRL-410"},
		{check: AuthorizedRunners(), name: "authorized_runners", id: "CTRL-511"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.name, tt.check.Name)
			assert.Equal(t, tt.id, tt.check.ID)
			assert.NotEmpty(t, tt.check.Issues)
			assert.Empty(t, tt.check.Providers, "config.NewCatalog sets the providers")
		})
	}
}
