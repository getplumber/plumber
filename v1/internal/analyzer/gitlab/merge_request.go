package gitlab

import (
	"context"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func (r *reader) approvalRules(ctx context.Context) ([]model.ApprovalRule, error) {
	list, err := collect(func(p gitlab.PaginationOptionFunc) ([]*gitlab.ProjectApprovalRule, *gitlab.Response, error) {
		opt := &gitlab.GetProjectApprovalRulesListsOptions{Page: 1, PerPage: perPage}
		return r.s.API.Projects.GetProjectApprovalRules(r.s.Project.ID, opt, gitlab.WithContext(ctx), p)
	})
	if err != nil {
		return nil, err
	}
	out := make([]model.ApprovalRule, 0, len(list))
	for _, a := range list {
		out = append(out, model.ApprovalRule{
			ID:                      a.ID,
			Name:                    a.Name,
			ApprovalsRequired:       int(a.ApprovalsRequired),
			CoversProtectedBranches: a.AppliesToAllProtectedBranches || len(a.ProtectedBranches) == 0,
			Conditional:             a.RuleType == "report_approver" || a.RuleType == "code_owner",
		})
	}
	return out, nil
}

func (r *reader) approvalSettings(ctx context.Context) (*model.ApprovalSettings, error) {
	s, _, err := r.s.API.Projects.GetApprovalConfiguration(r.s.Project.ID, gitlab.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	return &model.ApprovalSettings{
		PreventApprovalByAuthor:         !s.MergeRequestsAuthorApproval,
		PreventApprovalsByCommitters:    s.MergeRequestsDisableCommittersApproval,
		PreventEditingApprovalRulesInMR: s.DisableOverridingApproversPerMergeRequest,
		RequireReAuthToApprove:          s.RequirePasswordToApprove,
		BehaviorWhenCommitIsAdded:       behaviorOnCommit(s),
	}, nil
}

func behaviorOnCommit(s *gitlab.ProjectApprovals) string {
	switch {
	case s.SelectiveCodeOwnerRemovals:
		return "remove_approvals_by_code_owners"
	case s.ResetApprovalsOnPush:
		return "remove_all_approvals"
	}
	return "keep_approvals"
}

func (r *reader) mergeSettings() (*model.MergeSettings, error) {
	p := r.s.Project
	if p.MergeMethod == "" {
		return nil, errHiddenSettings
	}
	return &model.MergeSettings{
		MergeMethod:                     string(p.MergeMethod),
		SquashOption:                    string(p.SquashOption),
		MergePipelinesEnabled:           p.MergePipelinesEnabled,
		MergeTrainsEnabled:              p.MergeTrainsEnabled,
		AllowMergeOnSkippedPipeline:     p.AllowMergeOnSkippedPipeline,
		ResolveOutdatedDiffDiscussions:  p.ResolveOutdatedDiffDiscussions,
		PrintingMergeRequestLinkEnabled: p.PrintingMergeRequestLinkEnabled,
		RemoveSourceBranchAfterMerge:    p.RemoveSourceBranchAfterMerge,
		PipelinesMustSucceed:            p.OnlyAllowMergeIfPipelineSucceeds,
		AllThreadsMustBeResolved:        p.OnlyAllowMergeIfAllDiscussionsAreResolved,
	}, nil
}
