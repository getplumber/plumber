// Package protection prepares what the checks of github.repository.protection decide on.
package protection

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
)

type branchesInput struct {
	Branches      []model.Branch                     `json:"branches"`
	DefaultBranch string                             `json:"default_branch"`
	Config        configrepository.ProtectedBranches `json:"config"`
}

func Branches(cfg configrepository.ProtectedBranches) check.Check {
	return check.New("branches", "github.repository.protection.branches", cfg, func(doc *document.Document) (any, error) {
		return branchesInput{Branches: append([]model.Branch{}, doc.Branches...), DefaultBranch: doc.DefaultBranch, Config: cfg}, nil
	}).WithNeeds(need.Branches)
}
