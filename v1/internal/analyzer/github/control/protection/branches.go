package protection

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type branchesInput struct {
	Branches      []model.Branch                 `json:"branches"`
	DefaultBranch string                         `json:"default_branch"`
	Config        configgithub.ProtectedBranches `json:"config"`
}

func Branches(cfg configgithub.ProtectedBranches) check.Check {
	return check.New("branches", "github.protection.branches", cfg, func(doc *document.Document) (any, error) {
		return branchesInput{Branches: append([]model.Branch{}, doc.Branches...), DefaultBranch: doc.DefaultBranch, Config: cfg}, nil
	}).Reads(need.Branches)
}
