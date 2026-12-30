// Package protection prepares what the checks of gitlab.project.protection decide on.
package protection

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type branchesInput struct {
	Branches      []string                        `json:"branches"`
	DefaultBranch string                          `json:"default_branch"`
	Rules         []model.BranchRule              `json:"rules"`
	Config        configproject.ProtectedBranches `json:"config"`
}

func Branches(cfg configproject.ProtectedBranches) check.Check {
	return check.New("branches", "gitlab.project.protection.branches", cfg, func(doc *document.Document) (any, error) {
		return branchesOf(doc, cfg), nil
	}).WithNeeds(need.Branches, need.ProtectedBranches, need.Project)
}

func branchesOf(doc *document.Document, cfg configproject.ProtectedBranches) branchesInput {
	in := branchesInput{Branches: append([]string{}, doc.Branches...), Rules: append([]model.BranchRule{}, doc.BranchRules...), Config: cfg}
	if doc.Project != nil {
		in.DefaultBranch = doc.Project.DefaultBranch
	}
	return in
}
