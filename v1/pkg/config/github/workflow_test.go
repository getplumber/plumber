package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestWorkflow checks the JSON keys of Workflow: each is the name of a
// control, the last part of its path.
func TestWorkflow(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Workflow{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_not_inject_user_input_in_scripts", "must_not_write_untrusted_content_to_github_env", "must_not_use_dangerous_triggers", "pull_request_target_must_not_checkout_head", "untrusted_triggers_must_not_write_cache", "must_declare_permissions", "must_not_grant_permissions_write_all", "must_include_required_actions", "must_be_valid"}, jsonKeys(t, Workflow{MustNotInjectUserInputInScripts: &MustNotInjectUserInputInScripts{}, MustNotWriteUntrustedContentToGitHubEnv: &MustNotWriteUntrustedContentToGitHubEnv{}, MustNotUseDangerousTriggers: &MustNotUseDangerousTriggers{}, PullRequestTargetMustNotCheckoutHead: &PullRequestTargetMustNotCheckoutHead{}, UntrustedTriggersMustNotWriteCache: &UntrustedTriggersMustNotWriteCache{}, MustDeclarePermissions: &MustDeclarePermissions{}, MustNotGrantPermissionsWriteAll: &MustNotGrantPermissionsWriteAll{}, MustIncludeRequiredActions: &MustIncludeRequiredActions{}, MustBeValid: &MustBeValid{}}), "every control set")
}
