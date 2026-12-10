package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type MergeRequest struct {
	ApprovalRulesMustRequireMinimumApprovals   *ApprovalRulesMustRequireMinimumApprovals   `json:"approval_rules_must_require_minimum_approvals,omitzero"`
	ApprovalRulesMustCoverAllProtectedBranches *ApprovalRulesMustCoverAllProtectedBranches `json:"approval_rules_must_cover_all_protected_branches,omitzero"`
	ApprovalSettingsMustBeCompliant            *ApprovalSettingsMustBeCompliant            `json:"approval_settings_must_be_compliant,omitzero"`
	SettingsMustBeCompliant                    *SettingsMustBeCompliant                    `json:"settings_must_be_compliant,omitzero"`
}

type ApprovalRulesMustRequireMinimumApprovals struct {
	control.Toggle

	MinimumRequiredApprovals int `json:"minimum_required_approvals"`
}

type ApprovalRulesMustCoverAllProtectedBranches struct {
	control.Toggle
}

type ApprovalSettingsMustBeCompliant struct {
	control.Toggle

	PreventApprovalByAuthor *bool `json:"prevent_approval_by_author,omitzero"`

	PreventApprovalsByCommitters *bool `json:"prevent_approvals_by_committers,omitzero"`

	PreventEditingApprovalRulesInMR *bool `json:"prevent_editing_approval_rules_in_mr,omitzero"`

	RequireReAuthToApprove *bool `json:"require_re_auth_to_approve,omitzero"`

	BehaviorWhenCommitIsAdded *string `json:"behavior_when_commit_is_added,omitzero"`
}

type SettingsMustBeCompliant struct {
	control.Toggle

	MergeMethod *string `json:"merge_method,omitzero"`

	SquashOption *string `json:"squash_option,omitzero"`

	MergePipelinesEnabled *bool `json:"merge_pipelines_enabled,omitzero"`

	MergeTrainsEnabled *bool `json:"merge_trains_enabled,omitzero"`

	AllowMergeOnSkippedPipeline *bool `json:"allow_merge_on_skipped_pipeline,omitzero"`

	ResolveOutdatedDiffDiscussions *bool `json:"resolve_outdated_diff_discussions,omitzero"`

	PrintingMergeRequestLinkEnabled *bool `json:"printing_merge_request_link_enabled,omitzero"`

	RemoveSourceBranchAfterMerge *bool `json:"remove_source_branch_after_merge,omitzero"`

	PipelinesMustSucceed *bool `json:"pipelines_must_succeed,omitzero"`

	AllThreadsMustBeResolved *bool `json:"all_threads_must_be_resolved,omitzero"`
}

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
