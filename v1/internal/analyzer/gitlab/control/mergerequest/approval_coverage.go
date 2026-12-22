package mergerequest

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type approvalCoverageInput struct {
	Rules []model.ApprovalRule `json:"rules"`
}

func ApprovalCoverage(cfg configgitlab.ApprovalCoverage) check.Check {
	return check.New("approval_coverage", "gitlab.merge_request.approval_coverage", cfg, func(doc *document.Document) (any, error) {
		return approvalCoverageInput{Rules: append([]model.ApprovalRule{}, doc.ApprovalRules...)}, nil
	}).Reads(need.ApprovalRules)
}
