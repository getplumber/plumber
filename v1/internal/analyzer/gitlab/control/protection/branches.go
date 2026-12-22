package protection

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type branchesInput struct {
	Branches      []string                       `json:"branches"`
	DefaultBranch string                         `json:"default_branch"`
	Rules         []model.BranchRule             `json:"rules"`
	Config        configgitlab.ProtectedBranches `json:"config"`
}

func Branches(cfg configgitlab.ProtectedBranches) check.Check {
	return check.New("branches", "gitlab.protection.branches", cfg, func(doc *document.Document) (any, error) {
		return branchesOf(doc, cfg), nil
	}).Reads(need.Branches, need.ProtectedBranches, need.Project)
}

func branchesOf(doc *document.Document, cfg configgitlab.ProtectedBranches) branchesInput {
	in := branchesInput{Branches: append([]string{}, doc.Branches...), Rules: append([]model.BranchRule{}, doc.BranchRules...), Config: cfg}
	if doc.Project != nil {
		in.DefaultBranch = doc.Project.DefaultBranch
	}
	return in
}
