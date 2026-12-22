package model

type ApprovalRule struct {
	ID                      int64  `json:"id"`
	Name                    string `json:"name"`
	ApprovalsRequired       int    `json:"approvals_required"`
	CoversProtectedBranches bool   `json:"covers_protected_branches"`
	Conditional             bool   `json:"conditional"`
}

type ApprovalSettings struct {
	PreventApprovalByAuthor         bool   `json:"prevent_approval_by_author"`
	PreventApprovalsByCommitters    bool   `json:"prevent_approvals_by_committers"`
	PreventEditingApprovalRulesInMR bool   `json:"prevent_editing_approval_rules_in_mr"`
	RequireReAuthToApprove          bool   `json:"require_re_auth_to_approve"`
	BehaviorWhenCommitIsAdded       string `json:"behavior_when_commit_is_added"`
}

type MergeSettings struct {
	MergeMethod                     string `json:"merge_method"`
	SquashOption                    string `json:"squash_option"`
	MergePipelinesEnabled           bool   `json:"merge_pipelines_enabled"`
	MergeTrainsEnabled              bool   `json:"merge_trains_enabled"`
	AllowMergeOnSkippedPipeline     bool   `json:"allow_merge_on_skipped_pipeline"`
	ResolveOutdatedDiffDiscussions  bool   `json:"resolve_outdated_diff_discussions"`
	PrintingMergeRequestLinkEnabled bool   `json:"printing_merge_request_link_enabled"`
	RemoveSourceBranchAfterMerge    bool   `json:"remove_source_branch_after_merge"`
	PipelinesMustSucceed            bool   `json:"pipelines_must_succeed"`
	AllThreadsMustBeResolved        bool   `json:"all_threads_must_be_resolved"`
}
