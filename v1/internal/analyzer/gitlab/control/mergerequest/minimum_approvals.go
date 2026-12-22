package mergerequest

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type minimumApprovalsInput struct {
	Rules  []model.ApprovalRule          `json:"rules"`
	Config configgitlab.MinimumApprovals `json:"config"`
}

func MinimumApprovals(cfg configgitlab.MinimumApprovals) check.Check {
	return check.New("minimum_approvals", "gitlab.merge_request.minimum_approvals", cfg, func(doc *document.Document) (any, error) {
		return minimumApprovalsInput{Rules: append([]model.ApprovalRule{}, doc.ApprovalRules...), Config: cfg}, nil
	}).Reads(need.ApprovalRules)
}
