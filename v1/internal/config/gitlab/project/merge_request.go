package project

import "github.com/getplumber/plumber/v1/internal/config/control"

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
	}
}

func mergeRequest() control.Control {
	return control.Control{
		Name:        "project.merge_request",
		Description: "The approval rules and the merge request settings of the project.",
		Issues: []control.Issue{
			{
				Code:         "GL-PROJECT-MERGE-REQUEST-1",
				OldCode:      "ISSUE-502",
				Setting:      "minimum_approvals",
				RequiresTier: control.TierPremium,
				Severity:     control.SeverityHigh,
				Title:        "Merge request approval rule requires too few approvals",
				Fix:          "ask for more approvals in Settings > Merge requests",
				OWASP:        control.OWASPFlowControl,
				Description:  "A merge request approval rule that covers all protected branches requires fewer approvals than the configured minimum, so a protected branch can be merged with too little review.",
				Remediation:  "Raise the rule's required approvals in Settings > Merge requests > Approval rules to at least your configured minimum, or narrow the rule's scope if it is not meant to cover all protected branches.",
				Role:         control.RoleGate,
			},
			{
				Code:         "GL-PROJECT-MERGE-REQUEST-2",
				OldCode:      "ISSUE-503",
				Setting:      "approval_settings",
				RequiresTier: control.TierPremium,
				Severity:     control.SeverityHigh,
				Title:        "MR approval settings are not compliant",
				Fix:          "change the approval settings in Settings > Merge requests to match your rules",
				OWASP:        control.OWASPFlowControl,
				Description:  "The project's merge request approval settings fall short of the configured expectations (authors or committers can approve, rules can be overridden per MR, no re-authentication, or approvals survive new commits), so approvals can be weakened at the project level regardless of any approval rule.",
				Remediation:  "Tighten the project's approval settings in Settings > Merge requests: prevent approval by the author and by committers, prevent editing approval rules in merge requests, require re-authentication to approve, and remove approvals when new commits are added, as your policy requires.",
				Role:         control.RoleGate,
			},
			{
				Code:         "GL-PROJECT-MERGE-REQUEST-3",
				OldCode:      "ISSUE-504",
				Setting:      "approval_coverage",
				RequiresTier: control.TierPremium,
				Severity:     control.SeverityHigh,
				Title:        "No approval rule covers all protected branches",
				Fix:          "add an approval rule for all protected branches in Settings > Merge requests",
				OWASP:        control.OWASPFlowControl,
				Description:  "No merge request approval rule applies to all protected branches, so a protected branch can exist with no required approval and be merged without review.",
				Remediation:  "Add a merge request approval rule that applies to all protected branches in Settings > Merge requests > Approval rules.",
				Role:         control.RoleGate,
			},
			{
				Code:        "GL-PROJECT-MERGE-REQUEST-4",
				OldCode:     "ISSUE-506",
				Setting:     "merge_settings",
				Severity:    control.SeverityMedium,
				Convention:  true,
				Title:       "MR settings are not compliant",
				Fix:         "change Settings > Merge requests to match your rules",
				OWASP:       control.OWASPFlowControl,
				Description: "The project's merge-request/merge settings (merge method, squash policy, merge trains, source-branch removal, the pipeline and thread merge gates, and related options) do not match the configured expectations, so merges can happen in a way the policy does not allow.",
				Remediation: "Align the project's merge-request settings in Settings > Merge requests with your policy: set the required merge method and squash option, toggle the merge-train, skipped-pipeline, discussion-resolution and source-branch-removal options, and set the \"Pipelines must succeed\" and \"All threads must be resolved\" merge checks to the expected values.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
