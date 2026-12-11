package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProject(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "member_quota", "security_policy_source"}, jsonKeys(t, Project{}))
	assert.Equal(t, []string{"member_quota", "security_policy_source"}, checkNames(project()))
}
