package mergerequest

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type minimumApprovalsInput struct {
	Rules  []model.ApprovalRule           `json:"rules"`
	Config configproject.MinimumApprovals `json:"config"`
}

func MinimumApprovals(cfg configproject.MinimumApprovals) check.Check {
	return check.New("minimum_approvals", "gitlab.project.merge_request.minimum_approvals", cfg, func(doc *document.Document) (any, error) {
		return minimumApprovalsInput{Rules: append([]model.ApprovalRule{}, doc.ApprovalRules...), Config: cfg}, nil
	}).WithNeeds(need.ApprovalRules)
}
