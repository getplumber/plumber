// Package mergerequest prepares what the checks of gitlab.project.merge_request decide on.
package mergerequest

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type approvalCoverageInput struct {
	Rules []model.ApprovalRule `json:"rules"`
}

func ApprovalCoverage(cfg configproject.ApprovalCoverage) check.Check {
	return check.New("approval_coverage", "gitlab.project.merge_request.approval_coverage", cfg, func(doc *document.Document) (any, error) {
		return approvalCoverageInput{Rules: append([]model.ApprovalRule{}, doc.ApprovalRules...)}, nil
	}).WithNeeds(need.ApprovalRules)
}
