package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMergeRequest(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "minimum_approvals", "approval_coverage", "approval_settings", "merge_settings"}, jsonKeys(t, MergeRequest{}))
	assert.Equal(t, []string{"minimum_approvals", "approval_coverage", "approval_settings", "merge_settings"}, checkNames(mergeRequest()))
}
