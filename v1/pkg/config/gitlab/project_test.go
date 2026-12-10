package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProject(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Project{}), "every control left out")
	assert.ElementsMatch(t, []string{"members_must_respect_quota", "must_have_security_policy_source"}, jsonKeys(t, Project{MembersMustRespectQuota: &MembersMustRespectQuota{}, MustHaveSecurityPolicySource: &MustHaveSecurityPolicySource{}}), "every control set")
}
