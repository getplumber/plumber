package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type MergeRequest struct {
	control.Toggle

	MinimumApprovals MinimumApprovals `json:"minimum_approvals"`
	ApprovalCoverage ApprovalCoverage `json:"approval_coverage"`
	ApprovalSettings ApprovalSettings `json:"approval_settings"`
	MergeSettings    MergeSettings    `json:"merge_settings"`
}

type MinimumApprovals struct {
	control.Toggle

	MinimumRequiredApprovals int `json:"minimum_required_approvals"`
}

type ApprovalCoverage struct {
	control.Toggle
}

type ApprovalSettings struct {
	control.Toggle

	PreventApprovalByAuthor *bool `json:"prevent_approval_by_author,omitzero"`

	PreventApprovalsByCommitters *bool `json:"prevent_approvals_by_committers,omitzero"`

	PreventEditingApprovalRulesInMR *bool `json:"prevent_editing_approval_rules_in_mr,omitzero"`

	RequireReAuthToApprove *bool `json:"require_re_auth_to_approve,omitzero"`

	BehaviorWhenCommitIsAdded *string `json:"behavior_when_commit_is_added,omitzero"`
}

type MergeSettings struct {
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
		Enabled: true,
		MinimumApprovals: MinimumApprovals{
			MinimumRequiredApprovals: 1,
		},
		ApprovalCoverage: ApprovalCoverage{},
		ApprovalSettings: ApprovalSettings{},
		MergeSettings:    MergeSettings{},
	}
}
