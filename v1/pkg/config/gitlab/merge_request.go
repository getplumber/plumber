package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// MergeRequest holds the merge request controls.
type MergeRequest struct {
	ApprovalRulesMustRequireMinimumApprovals   *ApprovalRulesMustRequireMinimumApprovals   `json:"approval_rules_must_require_minimum_approvals,omitzero"`
	ApprovalRulesMustCoverAllProtectedBranches *ApprovalRulesMustCoverAllProtectedBranches `json:"approval_rules_must_cover_all_protected_branches,omitzero"`
	ApprovalSettingsMustBeCompliant            *ApprovalSettingsMustBeCompliant            `json:"approval_settings_must_be_compliant,omitzero"`
	SettingsMustBeCompliant                    *SettingsMustBeCompliant                    `json:"settings_must_be_compliant,omitzero"`
}

// ApprovalRulesMustRequireMinimumApprovals is the configuration of the control
// merge_request.approval_rules_must_require_minimum_approvals. Verifies that
// every merge request approval rule covering all protected branches requires
// at least the configured minimum number of approvals.
type ApprovalRulesMustRequireMinimumApprovals struct {
	control.Toggle

	// Fewest approvals a rule covering all protected branches must require; a
	// covering rule below this is flagged. Unset asserts nothing.
	MinimumRequiredApprovals int `json:"minimum_required_approvals"`
}

// ApprovalRulesMustCoverAllProtectedBranches is the configuration of the
// control merge_request.approval_rules_must_cover_all_protected_branches.
// Verifies that at least one merge request approval rule applies to every
// protected branch, so none can be merged without a required approval.
type ApprovalRulesMustCoverAllProtectedBranches struct {
	control.Toggle
}

// ApprovalSettingsMustBeCompliant is the configuration of the control
// merge_request.approval_settings_must_be_compliant. Verifies that the
// project's merge request approval settings (author and committer approval,
// rule overrides, re-authentication, approval reset on new commits) meet the
// configured policy.
type ApprovalSettingsMustBeCompliant struct {
	control.Toggle

	// When true, expects that merge request authors cannot approve their own
	// merge requests.
	PreventApprovalByAuthor *bool `json:"prevent_approval_by_author,omitzero"`

	// When true, expects that users who committed to a merge request cannot
	// approve it.
	PreventApprovalsByCommitters *bool `json:"prevent_approvals_by_committers,omitzero"`

	// When true, expects that approval rules cannot be overridden per merge
	// request.
	PreventEditingApprovalRulesInMR *bool `json:"prevent_editing_approval_rules_in_mr,omitzero"`

	// When true, expects that approving a merge request requires
	// re-authentication.
	RequireReAuthToApprove *bool `json:"require_re_auth_to_approve,omitzero"`

	// Minimum required strictness for what happens to existing approvals when
	// a commit is added to an open merge request; a project below the
	// configured rung is flagged.
	BehaviorWhenCommitIsAdded *string `json:"behavior_when_commit_is_added,omitzero"`
}

// SettingsMustBeCompliant is the configuration of the control
// merge_request.settings_must_be_compliant. Verifies that the project's merge
// request and merge settings (merge method, squash policy, merge trains,
// source-branch removal, the pipeline and thread merge gates) match the
// configured policy.
type SettingsMustBeCompliant struct {
	control.Toggle

	// Expected merge method. Unset is not checked.
	MergeMethod *string `json:"merge_method,omitzero"`

	// Expected squash policy. Unset is not checked.
	SquashOption *string `json:"squash_option,omitzero"`

	// Expected merged results pipelines setting. Unset is not checked.
	MergePipelinesEnabled *bool `json:"merge_pipelines_enabled,omitzero"`

	// Expected merge trains setting. Unset is not checked.
	MergeTrainsEnabled *bool `json:"merge_trains_enabled,omitzero"`

	// Expected value of "allow merge when the pipeline is skipped". Unset is
	// not checked.
	AllowMergeOnSkippedPipeline *bool `json:"allow_merge_on_skipped_pipeline,omitzero"`

	// Expected value of the setting that resolves outdated diff discussions.
	// Unset is not checked.
	ResolveOutdatedDiffDiscussions *bool `json:"resolve_outdated_diff_discussions,omitzero"`

	// Expected value of the setting that prints the merge request link on
	// push. Unset is not checked.
	PrintingMergeRequestLinkEnabled *bool `json:"printing_merge_request_link_enabled,omitzero"`

	// Expected default for deleting the source branch after merge. Unset is
	// not checked.
	RemoveSourceBranchAfterMerge *bool `json:"remove_source_branch_after_merge,omitzero"`

	// Expected value of GitLab's "Pipelines must succeed" merge gate
	// (only_allow_merge_if_pipeline_succeeds); unset means not checked.
	PipelinesMustSucceed *bool `json:"pipelines_must_succeed,omitzero"`

	// Expected value of GitLab's "All threads must be resolved" merge gate
	// (only_allow_merge_if_all_discussions_are_resolved); unset means not
	// checked.
	AllThreadsMustBeResolved *bool `json:"all_threads_must_be_resolved,omitzero"`
}

// defaultMergeRequest returns the mergerequest controls of the built-in default.
func defaultMergeRequest() MergeRequest {
	return MergeRequest{
		ApprovalRulesMustRequireMinimumApprovals: &ApprovalRulesMustRequireMinimumApprovals{
			MinimumRequiredApprovals: 1,
		},
		ApprovalRulesMustCoverAllProtectedBranches: &ApprovalRulesMustCoverAllProtectedBranches{},
		ApprovalSettingsMustBeCompliant:            &ApprovalSettingsMustBeCompliant{},
		SettingsMustBeCompliant:                    &SettingsMustBeCompliant{},
	}
}
