package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestPipeline checks the JSON keys of Pipeline: each is the name of a
// control, the last part of its path.
func TestPipeline(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Pipeline{}), "every control left out")
	assert.ElementsMatch(t, []string{"external_refs_must_not_collide", "must_not_enable_debug_trace", "must_not_execute_unverified_scripts", "must_not_use_docker_in_docker", "security_jobs_must_not_be_weakened", "must_not_include_hardcoded_jobs", "must_not_override_job_variables", "must_not_use_unsafe_variable_expansion", "must_include_component", "must_include_template"}, jsonKeys(t, Pipeline{ExternalRefsMustNotCollide: &ExternalRefsMustNotCollide{}, MustNotEnableDebugTrace: &MustNotEnableDebugTrace{}, MustNotExecuteUnverifiedScripts: &MustNotExecuteUnverifiedScripts{}, MustNotUseDockerInDocker: &MustNotUseDockerInDocker{}, SecurityJobsMustNotBeWeakened: &SecurityJobsMustNotBeWeakened{}, MustNotIncludeHardcodedJobs: &MustNotIncludeHardcodedJobs{}, MustNotOverrideJobVariables: &MustNotOverrideJobVariables{}, MustNotUseUnsafeVariableExpansion: &MustNotUseUnsafeVariableExpansion{}, MustIncludeComponent: &MustIncludeComponent{}, MustIncludeTemplate: &MustIncludeTemplate{}}), "every control set")
}
