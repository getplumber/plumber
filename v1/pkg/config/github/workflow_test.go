package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWorkflow(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "script_injection", "env_injection", "dangerous_triggers", "untrusted_checkout", "untrusted_cache_writes", "missing_permissions", "write_all_permissions", "required_actions", "invalid_workflows"}, jsonKeys(t, Workflow{}))
	assert.Equal(t, []string{"script_injection", "env_injection", "dangerous_triggers", "untrusted_checkout", "untrusted_cache_writes", "missing_permissions", "write_all_permissions", "required_actions", "invalid_workflows"}, checkNames(workflow()))
}
