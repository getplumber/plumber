package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestMergeRequest checks the JSON keys of MergeRequest: each is the name of a
// control, the last part of its path.
func TestMergeRequest(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, MergeRequest{}), "every control left out")
	assert.ElementsMatch(t, []string{"approval_rules_must_require_minimum_approvals", "approval_rules_must_cover_all_protected_branches", "approval_settings_must_be_compliant", "settings_must_be_compliant"}, jsonKeys(t, MergeRequest{ApprovalRulesMustRequireMinimumApprovals: &ApprovalRulesMustRequireMinimumApprovals{}, ApprovalRulesMustCoverAllProtectedBranches: &ApprovalRulesMustCoverAllProtectedBranches{}, ApprovalSettingsMustBeCompliant: &ApprovalSettingsMustBeCompliant{}, SettingsMustBeCompliant: &SettingsMustBeCompliant{}}), "every control set")
}
